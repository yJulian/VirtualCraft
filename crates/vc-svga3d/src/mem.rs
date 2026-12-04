//! Access to guest physical memory.

/// Guest physical memory as the VMM provides it. Both accessors copy (the
/// guest may change its memory concurrently) and fail for addresses outside
/// guest RAM.
pub trait GuestMem {
    fn read(&self, gpa: u64, buf: &mut [u8]) -> bool;
    fn write(&self, gpa: u64, data: &[u8]) -> bool;

    fn read_u32(&self, gpa: u64) -> Option<u32> {
        let mut b = [0; 4];
        self.read(gpa, &mut b).then(|| u32::from_le_bytes(b))
    }

    fn read_u64(&self, gpa: u64) -> Option<u64> {
        let mut b = [0; 8];
        self.read(gpa, &mut b).then(|| u64::from_le_bytes(b))
    }
}

/// Guest memory in a plain vector starting at address 0 (tests, tools).
pub struct VecMem(pub std::sync::Mutex<Vec<u8>>);

impl VecMem {
    pub fn new(size: usize) -> Self {
        VecMem(std::sync::Mutex::new(vec![0; size]))
    }
}

impl GuestMem for VecMem {
    fn read(&self, gpa: u64, buf: &mut [u8]) -> bool {
        let m = self.0.lock().unwrap();
        let Some(src) = usize::try_from(gpa).ok().and_then(|a| m.get(a..a.checked_add(buf.len())?)) else {
            return false;
        };
        buf.copy_from_slice(src);
        true
    }

    fn write(&self, gpa: u64, data: &[u8]) -> bool {
        let mut m = self.0.lock().unwrap();
        let Some(dst) = usize::try_from(gpa).ok().and_then(|a| m.get_mut(a..a.checked_add(data.len())?)) else {
            return false;
        };
        dst.copy_from_slice(data);
        true
    }
}
