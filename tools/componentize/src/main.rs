//! `componentize <core.wasm> <out.wasm>`: wraps a core module built for `wasm32-unknown-unknown`
//! (with wit-bindgen's component-type section) into a component. No WASI adapter: the component
//! imports only what its WIT world imports (contract §1.1).

use anyhow::{Context, Result, bail};

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [input, output] = args.as_slice() else {
        bail!("usage: componentize <core.wasm> <out.wasm>")
    };
    let module = std::fs::read(input).with_context(|| format!("reading {input}"))?;
    let component = wit_component::ComponentEncoder::default()
        .module(&module)?
        .validate(true)
        .encode()?;
    std::fs::write(output, component).with_context(|| format!("writing {output}"))?;
    Ok(())
}
