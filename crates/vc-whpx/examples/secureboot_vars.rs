//! Writes an OVMF variable store with the default Secure Boot keys enrolled
//! (the same code the VMM uses), or lists the variables of a store.
//! Usage: secureboot_vars <OVMF_VARS.fd> <out.fd>
//!        secureboot_vars --list <vars.fd>

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    match args.as_slice() {
        [_, flag, path] if flag == "--list" => {
            for v in vc_whpx::secureboot::read_variables(&std::fs::read(path)?)? {
                println!("{:<20} {:#04x} {:>6} bytes{}", v.name, v.attributes, v.data.len(), if v.live { "" } else { " (deleted)" });
            }
        }
        [_, input, output] => {
            std::fs::write(output, vc_whpx::secureboot::enroll_default_keys(std::fs::read(input)?)?)?;
        }
        _ => anyhow::bail!("usage: secureboot_vars <OVMF_VARS.fd> <out.fd> | --list <vars.fd>"),
    }
    Ok(())
}
