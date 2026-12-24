//! Targets: the port and memory map of a PC as a guest sees it, and the
//! restore of saved device states.

use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

use super::{ptr, Cur, Env, MemDisk, RAM};
use crate::bus::{Bus, MmioDevice, PioDevice};
use crate::devices::i8042::I8042;
use crate::devices::legacy::{AcpiPm, ApmPorts, DebugCon};
use crate::devices::pic::{DualPic, PicPort, PicPortKind};
use crate::devices::pit::{Pit, SpeakerPort};
use crate::devices::pvpanic::PvPanic;
use crate::devices::rtc::Rtc;
use crate::devices::serial::Serial;
use crate::fw_cfg::FwCfg;
use crate::pci::{self, PciBus, PciConfigPorts, PciDevice, PciSlot};
use crate::virtio::{self, VirtioPci};

/// Port ranges `(base, length)` of the devices on the bus.
const PORTS: &[(u16, u16)] = &[
    (0x3F8, 8), (0x61, 1), (0x60, 5), (0x40, 4), (0x70, 2), (0x20, 2), (0xA0, 2), (0x4D0, 2), (0xB2, 2), (0x402, 1), (0x505, 1),
    (0xB000, 12), (0x510, 12), (0xCF8, 8), (0x1F0, 8), (0x3F6, 1),
];

/// The devices of a PC without a CPU: everything a vCPU's I/O exits reach.
struct Pc {
    bus: Bus,
    pci: Arc<PciBus>,
    mem: Arc<crate::memory::GuestMemory>,
    pit: Arc<Mutex<Pit>>,
    pic: Arc<Mutex<DualPic>>,
}

fn pc() -> Pc {
    let env = Env::new();
    let mut bus = Bus::default();
    let io = |d: Arc<Mutex<dyn PioDevice>>| d;
    bus.add_pio(0x3F8, 8, io(Arc::new(Mutex::new(Serial::new(env.irq(4), Arc::new(|_: &[u8]| {}))))));
    let pit = Arc::new(Mutex::new(Pit::new(env.irq(0))));
    bus.add_pio(0x61, 1, Arc::new(Mutex::new(SpeakerPort::new(pit.clone()))));
    bus.add_pio(0x60, 5, Arc::new(Mutex::new(I8042::new(env.irq(1), env.irq(12), Box::new(|| {})))));
    bus.add_pio(0x40, 4, pit.clone());
    bus.add_pio(0x70, 2, Arc::new(Mutex::new(Rtc::with_memory(256 << 20, 0, false, env.irq(8)))));
    let pic = Arc::new(Mutex::new(DualPic::new(Box::new(|| {}))));
    bus.add_pio(0x20, 2, Arc::new(Mutex::new(PicPort::new(pic.clone(), PicPortKind::Master))));
    bus.add_pio(0xA0, 2, Arc::new(Mutex::new(PicPort::new(pic.clone(), PicPortKind::Slave))));
    bus.add_pio(0x4D0, 2, Arc::new(Mutex::new(PicPort::new(pic.clone(), PicPortKind::Elcr))));
    bus.add_pio(0xB2, 2, Arc::new(Mutex::new(ApmPorts::default())));
    bus.add_pio(0x402, 1, Arc::new(Mutex::new(DebugCon::new())));
    bus.add_pio(0x505, 1, Arc::new(Mutex::new(PvPanic::new(Box::new(|_| {})))));
    bus.add_pio(0xB000, 12, Arc::new(Mutex::new(AcpiPm::new(Box::new(|| {}), env.irq(9)))));
    let mut fw = FwCfg::new(2, 256 << 20, [7; 16]);
    fw.enable_dma(env.mem.clone());
    fw.add_file("etc/table-loader", vec![1; 300]);
    fw.add_file("etc/acpi/tables", vec![2; 4000]);
    fw.add_writable_file("etc/ramfb", vec![0; 28], Box::new(|_| {}));
    bus.add_pio(0x510, 12, Arc::new(Mutex::new(fw)));
    bus.add_mmio(crate::devices::ioapic::IOAPIC_BASE, crate::devices::ioapic::IOAPIC_SIZE, env.ioapic.clone());

    // PCI: chipset functions and a few devices with BARs.
    let (tx, _rx) = std::sync::mpsc::channel();
    let (net, _) = virtio::net::Net::new([2, 0, 0, 0, 0, 1], 2, tx);
    let (e1000, _) = crate::e1000::E1000::new([2, 0, 0, 0, 0, 2], env.mem.clone(), env.ioapic.clone(), 9, std::sync::mpsc::channel().0);
    let slot = |devfn: u8, dev: Arc<Mutex<dyn PciDevice>>| PciSlot { devfn, dev };
    let vpci = |d: Box<dyn virtio::VirtioDevice>| Arc::new(Mutex::new(VirtioPci::new(d, env.mem.clone(), env.hv.clone(), None)));
    let pci = PciBus::new(vec![
        slot(0, Arc::new(Mutex::new(pci::host_bridge()))),
        slot(8, Arc::new(Mutex::new(pci::isa_bridge()))),
        slot(0x0B, Arc::new(Mutex::new(pci::pm_function(0xB000)))),
        slot(0x18, vpci(Box::<virtio::rng::Rng>::default())),
        slot(0x20, vpci(Box::new(net))),
        slot(0x28, Arc::new(Mutex::new(e1000))),
        slot(
            0x30,
            Arc::new(Mutex::new(crate::nvme::Nvme::new(Box::new(MemDisk::new(64, 512, false)), None, "f".into(), env.mem.clone(), env.hv.clone(), env.ioapic.clone(), 11))),
        ),
    ]);
    bus.set_pci(pci.clone());
    bus.add_pio(0xCF8, 8, Arc::new(Mutex::new(PciConfigPorts::new(pci.clone(), Box::new(|| {})))));
    pci.assign_resources(0xE000_0000, 0xC000);
    Pc { bus, pci, mem: env.mem, pit, pic }
}

/// An access size a vCPU's exit has.
fn width(cur: &mut Cur) -> usize {
    cur.pick(&[1usize, 1, 2, 4, 4])
}

pub fn platform(data: &[u8]) {
    let pc = pc();
    let mut cur = Cur::new(data);
    let mut steps = 0;
    while !cur.done() && steps < 600 {
        steps += 1;
        match cur.u8() % 10 {
            // Port I/O, mostly into a device, sometimes anywhere.
            0..=3 => {
                let port = if cur.u8() % 8 == 0 {
                    cur.u16()
                } else {
                    let (base, len) = cur.pick(PORTS);
                    base + cur.u16() % (len + 1)
                };
                let len = width(&mut cur);
                if cur.u8() % 2 == 0 {
                    let v = cur.u32();
                    pc.bus.pio_write(port, &v.to_le_bytes()[..len]);
                } else {
                    pc.bus.pio_read(port, &mut vec![0u8; len]);
                }
            }
            // PCI configuration through 0xCF8 / 0xCFC.
            4 | 5 => {
                let devfn = cur.pick(&[0u8, 8, 0x0B, 0x18, 0x20, 0x28, 0x30, 0x38]) as u32;
                let reg = cur.u8() as u32 & 0xFC;
                pc.bus.pio_write(0xCF8, &(0x8000_0000 | devfn << 8 | reg).to_le_bytes());
                let len = width(&mut cur);
                if cur.u8() % 2 == 0 {
                    let v = cur.u32();
                    pc.bus.pio_write(0xCFC + cur.below(4) as u16 % 4, &v.to_le_bytes()[..len.min(2)]);
                } else {
                    pc.bus.pio_read(0xCFC, &mut vec![0u8; len]);
                }
            }
            // Memory: IOAPIC, BAR windows of the devices, anything.
            6 | 7 => {
                let gpa = match cur.u8() % 4 {
                    0 => crate::devices::ioapic::IOAPIC_BASE + cur.u16() as u64 % 0x1000,
                    1 => cur.u64(),
                    _ => 0xE000_0000 + cur.u32() as u64 % 0x20_0000,
                };
                let len = cur.pick(&[1usize, 2, 4, 4, 8]);
                if cur.u8() % 2 == 0 {
                    pc.bus.mmio_write(gpa, &cur.u64().to_le_bytes()[..len]);
                } else {
                    pc.bus.mmio_read(gpa, &mut vec![0u8; len]);
                }
            }
            // Structures for the DMA interface of fw_cfg.
            8 => {
                let at = ptr(&mut cur);
                let _ = pc.mem.write(at, &cur.bytes(48));
            }
            // Lines of the interrupt controller.
            _ => {
                let irq = cur.below(16) as u8;
                pc.pic.lock().unwrap().set_irq(irq, cur.u8() % 2 == 0);
            }
        }
    }
    let _ = (&pc.pit, &pc.pci, RAM);
}

// ---- Saved states ----

/// Changes one value somewhere in `v`, the way a damaged or hostile state file would.
fn damage(v: &mut Value, cur: &mut Cur) {
    match v {
        Value::Object(m) if !m.is_empty() && cur.u8() % 4 != 0 => {
            let keys: Vec<String> = m.keys().cloned().collect();
            let k = keys[cur.below(keys.len())].clone();
            match cur.u8() % 8 {
                0 => {
                    m.remove(&k);
                }
                _ => damage(m.get_mut(&k).unwrap(), cur),
            }
        }
        Value::Array(a) if !a.is_empty() && cur.u8() % 3 != 0 => {
            let i = cur.below(a.len());
            match cur.u8() % 8 {
                0 => {
                    a.truncate(i);
                }
                1 => {
                    let e = a[i].clone();
                    a.extend(std::iter::repeat(e).take(1 + cur.below(40)));
                }
                _ => damage(&mut a[i], cur),
            }
        }
        _ => {
            *v = match cur.u8() % 12 {
                0 => json!(0),
                1 => json!(-1),
                2 => json!(u64::MAX),
                3 => json!(i64::MIN),
                4 => json!(1u64 << 31),
                5 => json!(1u64 << 53),
                6 => json!(cur.u32()),
                7 => json!(null),
                8 => json!("x"),
                9 => json!([]),
                10 => json!({}),
                _ => json!(cur.u64()),
            }
        }
    }
}

/// Saves a device, damages the state and restores it; then the device is used.
fn restore_pci(data: &[u8], dev: Arc<Mutex<dyn PciDevice>>) {
    let mut cur = Cur::new(data);
    // Some life first, so that the state has content.
    for _ in 0..cur.below(20) {
        let off = cur.u16() as u64 % 0x200;
        dev.lock().unwrap().bar_write(0, off, &cur.u32().to_le_bytes());
    }
    let mut state = dev.lock().unwrap().save_state();
    for _ in 0..1 + cur.below(3) {
        damage(&mut state, &mut cur);
    }
    let _ = dev.lock().unwrap().restore_state(&state);
    for _ in 0..cur.below(20) {
        let off = cur.u16() as u64 % 0x200;
        let mut b = [0u8; 4];
        if cur.u8() % 2 == 0 {
            dev.lock().unwrap().bar_write(0, off, &cur.u32().to_le_bytes());
        } else {
            dev.lock().unwrap().bar_read(0, off, &mut b);
        }
    }
}

fn restore_pio(data: &[u8], dev: Arc<Mutex<dyn PioDevice>>, ports: u16) {
    let mut cur = Cur::new(data);
    for _ in 0..cur.below(20) {
        let v = cur.u32();
        dev.lock().unwrap().pio_write(cur.u16() % ports, &v.to_le_bytes()[..1 + cur.below(2)]);
    }
    let Some(mut state) = dev.lock().unwrap().save_state() else { return };
    for _ in 0..1 + cur.below(3) {
        damage(&mut state, &mut cur);
    }
    let _ = dev.lock().unwrap().restore_state(&state);
    for _ in 0..cur.below(20) {
        let v = cur.u32();
        if cur.u8() % 2 == 0 {
            dev.lock().unwrap().pio_write(cur.u16() % ports, &v.to_le_bytes()[..1]);
        } else {
            dev.lock().unwrap().pio_read(cur.u16() % ports, &mut [0u8; 1]);
        }
    }
}

/// The state of every device that has one, damaged.
pub fn device_state(data: &[u8]) {
    let env = Env::new();
    let mut cur = Cur::new(data);
    let which = cur.u8() % 14;
    let rest = &data[1.min(data.len())..];
    let vpci = |d: Box<dyn virtio::VirtioDevice>| Arc::new(Mutex::new(VirtioPci::new(d, env.mem.clone(), env.hv.clone(), None)));
    match which {
        0 => restore_pci(rest, vpci(Box::<virtio::rng::Rng>::default())),
        1 => {
            let (tx, _rx) = std::sync::mpsc::channel();
            restore_pci(rest, vpci(Box::new(virtio::net::Net::new([2, 0, 0, 0, 0, 1], 2, tx).0)))
        }
        2 => restore_pci(rest, vpci(Box::new(virtio::balloon::Balloon::new(RAM, true, env.mem.clone()).0))),
        3 => restore_pci(rest, vpci(Box::new(virtio::vsock::Vsock::new(Arc::default())))),
        4 => {
            let dev = Arc::new(Mutex::new(crate::nvme::Nvme::new(Box::new(MemDisk::new(64, 512, false)), None, "f".into(), env.mem.clone(), env.hv.clone(), env.ioapic.clone(), 11)));
            crate::nvme::Nvme::bind(&dev);
            restore_pci(rest, dev)
        }
        5 => {
            let (tx, _rx) = std::sync::mpsc::channel();
            restore_pci(rest, Arc::new(Mutex::new(crate::e1000::E1000::new([2, 0, 0, 0, 0, 2], env.mem.clone(), env.ioapic.clone(), 9, tx).0)))
        }
        6 => restore_pio(rest, Arc::new(Mutex::new(Pit::new(env.irq(0)))), 4),
        7 => restore_pio(rest, Arc::new(Mutex::new(PicPort::new(Arc::new(Mutex::new(DualPic::new(Box::new(|| {})))), PicPortKind::Master))), 2),
        8 => restore_pio(rest, Arc::new(Mutex::new(Rtc::with_memory(256 << 20, 0, false, env.irq(8)))), 2),
        9 => restore_pio(rest, Arc::new(Mutex::new(I8042::new(env.irq(1), env.irq(12), Box::new(|| {})))), 5),
        10 => restore_pio(rest, Arc::new(Mutex::new(Serial::new(env.irq(4), Arc::new(|_: &[u8]| {})))), 8),
        11 => restore_pio(rest, Arc::new(Mutex::new(AcpiPm::new(Box::new(|| {}), env.irq(9)))), 12),
        12 => {
            let ports = Arc::new(Mutex::new(PciConfigPorts::new(PciBus::new(vec![]), Box::new(|| {}))));
            restore_pio(rest, ports, 8)
        }
        _ => {
            // The IOAPIC is memory mapped.
            let mut c = Cur::new(rest);
            let io = env.ioapic.clone();
            let mut state = io.lock().unwrap().save_state().unwrap_or(json!({}));
            for _ in 0..1 + c.below(3) {
                damage(&mut state, &mut c);
            }
            let _ = io.lock().unwrap().restore_state(&state);
            for _ in 0..c.below(20) {
                io.lock().unwrap().mmio_write(c.below(2) as u64 * 0x10, &c.u32().to_le_bytes());
            }
        }
    }
}
