//! Makes every Markdown guide available to rustdoc's doctest runner.

use std::io::Write;
use std::{env, fs, io, path::Path};

fn collect_pages(directory: &Path, pages: &mut Vec<std::path::PathBuf>) -> io::Result<()> {
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        if path.is_dir() {
            collect_pages(&path, pages)?;
        } else if path.extension().is_some_and(|extension| extension == "md") {
            pages.push(path);
        }
    }
    Ok(())
}

fn main() -> io::Result<()> {
    println!("cargo:rustc-check-cfg=cfg(laravel_legacy_csrf)");
    println!("cargo:rerun-if-changed=docs");
    let mut pages = Vec::new();
    collect_pages(Path::new("docs"), &mut pages)?;
    pages.sort();

    let output =
        env::var_os("OUT_DIR").ok_or_else(|| io::Error::other("Cargo must set OUT_DIR"))?;
    let mut tests = fs::File::create(Path::new(&output).join("documentation.rs"))?;
    for (index, path) in pages.iter().enumerate() {
        // A Rust string literal also escapes Windows paths and quotes in paths.
        let path = fs::canonicalize(path)?;
        writeln!(
            tests,
            "#[doc = include_str!({:?})]\nmod page_{index} {{}}",
            path.to_str().ok_or_else(|| io::Error::new(
                io::ErrorKind::InvalidData,
                "Documentation paths must be UTF-8"
            ))?
        )?;
    }
    Ok(())
}
