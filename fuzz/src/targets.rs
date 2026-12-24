//! The registry of all targets: device models from `vc-vmm`, plus the file
//! parsers of `vc-disk` and `vc-tpm`.

#[derive(Clone, Copy)]
pub struct Target {
    pub name: &'static str,
    pub run: fn(&[u8]),
}

pub fn all() -> Vec<Target> {
    let mut v: Vec<Target> = vc_vmm::fuzz::targets().iter().map(|&(name, run)| Target { name, run }).collect();
    v.extend(crate::extra::TARGETS.iter().map(|&(name, run)| Target { name, run }));
    v
}
