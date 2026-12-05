//! Shows the VM's shared Direct3D 11 display texture without copying it
//! through the CPU: the texture is opened on a D3D11 device of this process
//! and mapped into egui's OpenGL context with `WGL_NV_DX_interop2`, then
//! drawn in a paint callback.
//!
//! Access to the texture is serialized with its keyed mutex (key 0) against
//! the VM process, which writes it. GL samples a local copy, since drivers
//! do not register keyed-mutex textures for interop.

use std::ffi::c_void;
use std::sync::{Arc, Mutex};

use eframe::egui;
use eframe::egui_glow;
use eframe::glow::{self, HasContext};
use vc_core::GpuFrame;
use windows::core::{s, Interface, HSTRING};
use windows::Win32::Foundation::HMODULE;
use windows::Win32::Graphics::Direct3D::{D3D_DRIVER_TYPE_HARDWARE, D3D_FEATURE_LEVEL_11_0};
use windows::Win32::Graphics::Direct3D11::*;
use windows::Win32::Graphics::Dxgi::{IDXGIKeyedMutex, DXGI_SHARED_RESOURCE_READ};
use windows::Win32::Graphics::OpenGL::wglGetProcAddress;

type OpenDevice = unsafe extern "system" fn(*mut c_void) -> *mut c_void;
type CloseDevice = unsafe extern "system" fn(*mut c_void) -> i32;
type RegisterObject = unsafe extern "system" fn(*mut c_void, *mut c_void, u32, u32, u32) -> *mut c_void;
type UnregisterObject = unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32;
type LockObjects = unsafe extern "system" fn(*mut c_void, i32, *mut *mut c_void) -> i32;

const WGL_ACCESS_READ_ONLY_NV: u32 = 0;
/// `WAIT_TIMEOUT`, which `AcquireSync` returns as a success code.
const WAIT_TIMEOUT: i32 = 0x102;

struct Wgl {
    open_device: OpenDevice,
    close_device: CloseDevice,
    register: RegisterObject,
    unregister: UnregisterObject,
    lock: LockObjects,
    unlock: LockObjects,
}

/// The opened shared texture and the local copy GL samples. Drivers do not
/// register textures with a keyed mutex for GL interop, so each frame is
/// copied (on the GPU) into a plain texture of this process.
struct Opened {
    frame: GpuFrame,
    shared: ID3D11Texture2D,
    mutex: IDXGIKeyedMutex,
    local: ID3D11Texture2D,
    gl_texture: glow::Texture,
    object: *mut c_void,
}

struct Ready {
    wgl: Wgl,
    device: ID3D11Device1,
    context: ID3D11DeviceContext,
    interop: *mut c_void,
    program: glow::Program,
    vao: glow::VertexArray,
    opened: Option<Opened>,
}

enum State {
    /// Not tried yet (needs the GL context, i.e. a paint callback).
    Untried,
    Failed(String),
    Ready(Ready),
}

/// Shared between the view and its paint callbacks.
pub struct GpuView {
    state: Arc<Mutex<State>>,
}

// SAFETY: the D3D and GL objects are only used from paint callbacks, which
// run on the GUI thread with egui's GL context current.
unsafe impl Send for State {}

const VERTEX_SHADER: &str = "#version 140
out vec2 uv;
void main() {
    vec2 p = vec2(float(gl_VertexID & 1), float((gl_VertexID >> 1) & 1));
    uv = vec2(p.x, 1.0 - p.y);
    gl_Position = vec4(p * 2.0 - 1.0, 0.0, 1.0);
}";

/// The guest picture has no meaningful alpha (BGRX surfaces).
const FRAGMENT_SHADER: &str = "#version 140
in vec2 uv;
uniform sampler2D picture;
out vec4 color;
void main() {
    color = vec4(texture(picture, uv).rgb, 1.0);
}";

impl GpuView {
    pub fn new() -> Self {
        GpuView { state: Arc::new(Mutex::new(State::Untried)) }
    }

    /// `Some(true)` when shared textures can be shown, `None` until tried.
    pub fn capable(&self) -> Option<bool> {
        match &*self.state.lock().unwrap() {
            State::Untried => None,
            State::Failed(_) => Some(false),
            State::Ready(_) => Some(true),
        }
    }

    /// Why shared textures cannot be shown.
    pub fn failure(&self) -> Option<String> {
        match &*self.state.lock().unwrap() {
            State::Failed(e) => Some(e.clone()),
            _ => None,
        }
    }

    /// A paint callback that only sets up the interop (and draws nothing).
    pub fn probe(&self, rect: egui::Rect) -> egui::PaintCallback {
        let state = self.state.clone();
        let callback = egui_glow::CallbackFn::new(move |_info, painter| {
            let mut s = state.lock().unwrap();
            if matches!(*s, State::Untried) {
                *s = match setup(painter.gl()) {
                    Ok(r) => State::Ready(r),
                    Err(e) => State::Failed(e),
                };
            }
        });
        egui::PaintCallback { rect, callback: Arc::new(callback) }
    }

    /// A paint callback that draws `frame` into `rect`.
    pub fn paint(&self, rect: egui::Rect, frame: GpuFrame) -> egui::PaintCallback {
        let state = self.state.clone();
        let callback = egui_glow::CallbackFn::new(move |info, painter| {
            let mut s = state.lock().unwrap();
            let State::Ready(r) = &mut *s else { return };
            // egui sets the viewport for callbacks, but not the clip (scroll areas).
            let clip = info.clip_rect_in_pixels();
            // SAFETY: plain GL state calls; egui restores its state afterwards.
            unsafe {
                painter.gl().enable(glow::SCISSOR_TEST);
                painter.gl().scissor(clip.left_px, clip.from_bottom_px, clip.width_px, clip.height_px);
            }
            if let Err(e) = r.draw(painter.gl(), &frame) {
                *s = State::Failed(e);
            }
        });
        egui::PaintCallback { rect, callback: Arc::new(callback) }
    }
}

/// Loads the WGL interop functions and creates the D3D11 device, the
/// interop device and the drawing program.
fn setup(gl: &glow::Context) -> Result<Ready, String> {
    let wgl = load_wgl().ok_or("WGL_NV_DX_interop2 is not available")?;
    let (mut device, mut level, mut context) = (None, Default::default(), None);
    // SAFETY: out-pointers to locals.
    unsafe {
        D3D11CreateDevice(
            None,
            D3D_DRIVER_TYPE_HARDWARE,
            HMODULE::default(),
            D3D11_CREATE_DEVICE_BGRA_SUPPORT,
            Some(&[D3D_FEATURE_LEVEL_11_0]),
            D3D11_SDK_VERSION,
            Some(&mut device),
            Some(&mut level),
            Some(&mut context),
        )
    }
    .map_err(|e| format!("Direct3D 11: {e}"))?;
    let device: ID3D11Device = device.ok_or("Direct3D 11: no device")?;
    let context: ID3D11DeviceContext = context.ok_or("Direct3D 11: no context")?;
    let device1: ID3D11Device1 = device.cast().map_err(|e| format!("Direct3D 11.1: {e}"))?;
    // SAFETY: a valid D3D device pointer.
    let interop = unsafe { (wgl.open_device)(device.as_raw()) };
    if interop.is_null() {
        return Err("wglDXOpenDeviceNV failed (GPU of the window differs from Direct3D's?)".into());
    }
    // SAFETY: GL calls with the context current (inside a paint callback).
    let (program, vao) = unsafe { create_program(gl) }.inspect_err(|_| unsafe {
        (wgl.close_device)(interop);
    })?;
    Ok(Ready { wgl, device: device1, context, interop, program, vao, opened: None })
}

fn load_wgl() -> Option<Wgl> {
    // SAFETY: the names are valid; a GL context is current.
    unsafe {
        let f = |name| wglGetProcAddress(name);
        Some(Wgl {
            open_device: std::mem::transmute::<unsafe extern "system" fn() -> isize, OpenDevice>(f(s!("wglDXOpenDeviceNV"))?),
            close_device: std::mem::transmute::<unsafe extern "system" fn() -> isize, CloseDevice>(f(s!("wglDXCloseDeviceNV"))?),
            register: std::mem::transmute::<unsafe extern "system" fn() -> isize, RegisterObject>(f(s!("wglDXRegisterObjectNV"))?),
            unregister: std::mem::transmute::<unsafe extern "system" fn() -> isize, UnregisterObject>(f(s!("wglDXUnregisterObjectNV"))?),
            lock: std::mem::transmute::<unsafe extern "system" fn() -> isize, LockObjects>(f(s!("wglDXLockObjectsNV"))?),
            unlock: std::mem::transmute::<unsafe extern "system" fn() -> isize, LockObjects>(f(s!("wglDXUnlockObjectsNV"))?),
        })
    }
}

/// # Safety
/// The GL context must be current.
unsafe fn create_program(gl: &glow::Context) -> Result<(glow::Program, glow::VertexArray), String> {
    let program = gl.create_program()?;
    let mut shaders = Vec::new();
    for (kind, src) in [(glow::VERTEX_SHADER, VERTEX_SHADER), (glow::FRAGMENT_SHADER, FRAGMENT_SHADER)] {
        let shader = gl.create_shader(kind)?;
        gl.shader_source(shader, src);
        gl.compile_shader(shader);
        if !gl.get_shader_compile_status(shader) {
            return Err(format!("display shader: {}", gl.get_shader_info_log(shader)));
        }
        gl.attach_shader(program, shader);
        shaders.push(shader);
    }
    gl.link_program(program);
    for s in shaders {
        gl.detach_shader(program, s);
        gl.delete_shader(s);
    }
    if !gl.get_program_link_status(program) {
        return Err(format!("display program: {}", gl.get_program_info_log(program)));
    }
    let vao = gl.create_vertex_array()?;
    Ok((program, vao))
}

impl Ready {
    /// Opens `frame`'s texture if it is not the one already open.
    fn open(&mut self, gl: &glow::Context, frame: &GpuFrame) -> Result<(), String> {
        if self.opened.as_ref().is_some_and(|o| &o.frame == frame) {
            return Ok(());
        }
        self.close(gl);
        // SAFETY: D3D/WGL/GL calls with valid objects and the context current.
        unsafe {
            let shared: ID3D11Texture2D = self
                .device
                .OpenSharedResourceByName(&HSTRING::from(&frame.name), DXGI_SHARED_RESOURCE_READ.0)
                .map_err(|e| format!("open display texture: {e}"))?;
            let mutex: IDXGIKeyedMutex = shared.cast().map_err(|e| format!("display texture mutex: {e}"))?;
            let mut desc = D3D11_TEXTURE2D_DESC::default();
            shared.GetDesc(&mut desc);
            desc.BindFlags = (D3D11_BIND_SHADER_RESOURCE.0 | D3D11_BIND_RENDER_TARGET.0) as u32;
            desc.MiscFlags = 0;
            desc.CPUAccessFlags = 0;
            desc.Usage = D3D11_USAGE_DEFAULT;
            let mut local = None;
            self.device.CreateTexture2D(&desc, None, Some(&mut local)).map_err(|e| format!("display copy: {e}"))?;
            let local = local.ok_or("display copy: no texture")?;
            let gl_texture = gl.create_texture()?;
            let object = (self.wgl.register)(self.interop, local.as_raw(), gl_texture.0.get(), glow::TEXTURE_2D, WGL_ACCESS_READ_ONLY_NV);
            if object.is_null() {
                gl.delete_texture(gl_texture);
                return Err("wglDXRegisterObjectNV failed".into());
            }
            self.opened = Some(Opened { frame: frame.clone(), shared, mutex, local, gl_texture, object });
        }
        Ok(())
    }

    fn close(&mut self, gl: &glow::Context) {
        if let Some(o) = self.opened.take() {
            // SAFETY: registered by `open`.
            unsafe {
                (self.wgl.unregister)(self.interop, o.object);
                gl.delete_texture(o.gl_texture);
            }
        }
    }

    fn draw(&mut self, gl: &glow::Context, frame: &GpuFrame) -> Result<(), String> {
        self.open(gl, frame)?;
        let o = self.opened.as_mut().expect("opened above");
        // SAFETY: valid objects; the context is current. The keyed mutex
        // keeps the VM from writing while the texture is sampled.
        unsafe {
            // Take the newest frame from the shared texture (skipped while
            // the VM writes it: the previous copy is shown once more).
            let hr = (Interface::vtable(&o.mutex).AcquireSync)(Interface::as_raw(&o.mutex), 0, 20);
            if hr.0 >= 0 && hr.0 != WAIT_TIMEOUT {
                self.context.CopyResource(&o.local, &o.shared);
                let _ = o.mutex.ReleaseSync(0);
            }
            if (self.wgl.lock)(self.interop, 1, &mut o.object) == 0 {
                return Err("wglDXLockObjectsNV failed".into());
            }
            gl.use_program(Some(self.program));
            gl.bind_vertex_array(Some(self.vao));
            gl.active_texture(glow::TEXTURE0);
            gl.bind_texture(glow::TEXTURE_2D, Some(o.gl_texture));
            gl.tex_parameter_i32(glow::TEXTURE_2D, glow::TEXTURE_MIN_FILTER, glow::LINEAR as i32);
            gl.tex_parameter_i32(glow::TEXTURE_2D, glow::TEXTURE_MAG_FILTER, glow::LINEAR as i32);
            gl.tex_parameter_i32(glow::TEXTURE_2D, glow::TEXTURE_WRAP_S, glow::CLAMP_TO_EDGE as i32);
            gl.tex_parameter_i32(glow::TEXTURE_2D, glow::TEXTURE_WRAP_T, glow::CLAMP_TO_EDGE as i32);
            gl.uniform_1_i32(gl.get_uniform_location(self.program, "picture").as_ref(), 0);
            gl.disable(glow::BLEND);
            gl.draw_arrays(glow::TRIANGLE_STRIP, 0, 4);
            gl.bind_texture(glow::TEXTURE_2D, None);
            gl.bind_vertex_array(None);
            gl.use_program(None);
            (self.wgl.unlock)(self.interop, 1, &mut o.object);
        }
        Ok(())
    }
}
