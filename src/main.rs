// BombForge - recursive zip archive bomb builder / analyzer.
// Use only for testing archive-handling defenses on your own systems.
//
// Usage:
//   bombforge [-l layers] [-s inner_size] [-o out.zip] [--password PW]
//         [--passwords outer,mid,inner] [--enc zipcrypto|aes]
//   bombforge --analyze <file.zip> [--extract] [--cap bytes]
//         [--password PW] [--passwords outer,mid,inner]
//

use anyhow::Result;
use clap::Parser;
use bombforge::bomb;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(name = "bombforge", version = "1.0.0",
          about = "Recursive zip archive bomb builder/analyzer (Rust port)")]
struct Args {
    /// Nesting layers
    #[arg(short = 'l', long, default_value_t = 3)]
    layers: usize,
    /// Innermost payload size (bytes, zeros)
    #[arg(short = 's', long, default_value_t = 1_048_576)]
    inner_size: usize,
    /// Output archive
    #[arg(short = 'o', long, default_value = "42.zip")]
    output: PathBuf,
    /// Analyze an existing archive instead of building one
    #[arg(long)]
    analyze: Option<PathBuf>,
    /// With --analyze: also expand and verify the innermost payload
    #[arg(long)]
    extract: bool,
    /// Maximum bytes expanded per layer
    #[arg(long, default_value_t = 256 * 1024 * 1024)]
    cap: usize,
    /// Password for encrypted layers (same password on every layer)
    #[arg(long)]
    password: Option<String>,
    /// Per-layer passwords, outermost first (comma separated)
    #[arg(long)]
    passwords: Option<String>,
    /// Layer encryption: none (default), zipcrypto or aes (AES-256 AE-2)
    #[arg(long, default_value = "none")]
    enc: String,
}

fn password_list(args: &Args) -> Vec<String> {
    if let Some(list) = &args.passwords {
        list.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
    } else if let Some(pw) = &args.password {
        vec![pw.clone()]
    } else {
        Vec::new()
    }
}

fn enc_mode(args: &Args) -> Result<bomb::EncMode> {
    match args.enc.to_lowercase().as_str() {
        "none" => Ok(bomb::EncMode::None),
        "zipcrypto" => Ok(bomb::EncMode::ZipCrypto),
        "aes" | "aes256" => Ok(bomb::EncMode::Aes256),
        other => anyhow::bail!("unknown --enc '{}' (use none|zipcrypto|aes)", other),
    }
}

fn main() -> Result<()> {
    let args = Args::parse();

    let passwords = password_list(&args);

    if let Some(path) = &args.analyze {
        let data = std::fs::read(path)?;
        let an = bomb::analyze_pw(&data, args.cap, &passwords);
        println!("file      : {}", path.display());
        println!("disk size : {} bytes", an.disk_size);
        println!("layers    : {}", an.layers);
        println!("encrypted : {} layer(s)", an.encrypted_layers);
        if let Some(e) = &an.password_error {
            println!("password  : {}", e);
        }
        println!("inner size: {} bytes", an.inner_size);
        if an.entries > 0 {
            println!("entries   : {}", an.entries);
            println!("declared  : {} bytes", an.declared_size);
            println!("overlap   : {}{}", if an.overlapping { "yes (entries share data)" } else { "no" },
                     if an.zip64 { ", zip64" } else { "" });
        }
        let effective = an.inner_size.max(an.declared_size as usize);
        let ratio = if an.disk_size > 0 {
            effective as f64 / an.disk_size as f64
        } else {
            0.0
        };
        println!("ratio     : {:.1}x", ratio);
        println!("truncated : {}", if an.truncated { "yes (cap reached)" } else { "no" });
        if args.extract {
            let inner = bomb::extract_pw(&data, args.cap, &passwords)?;
            println!("extracted : {} bytes (all zero: {})", inner.len(),
                     inner.iter().all(|&b| b == 0));
        }
        return Ok(());
    }

    let data = bomb::build_opts(args.layers, args.inner_size, enc_mode(&args)?, &passwords)?;
    std::fs::write(&args.output, &data)?;
    println!("[+] built {} layer(s), inner {} bytes -> {} ({} bytes on disk)",
             args.layers, args.inner_size, args.output.display(), data.len());
    Ok(())
}
