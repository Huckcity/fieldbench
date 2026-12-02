use crate::output::{CliOutcome, CliResult, Table, now_epoch_s, print_json};
use clap::{Args, Subcommand};
use fb_core::{FbError, FbResult, LicenseClaims, LicenseFeature, LicenseStatus, LicenseTier};
use fb_license::{
    ENV_LICENSE_KEY, TierGate, active_verifying_key, default_license_path, load_active_license,
    mint_license_key, sandbox_signing_key, save_license_key, verify_license_key_with_pubkey,
};
use serde_json::json;
use std::path::{Path, PathBuf};

const ALL_FEATURES: &[LicenseFeature] = &[
    LicenseFeature::UnlimitedTrace,
    LicenseFeature::Mf4BlfExport,
    LicenseFeature::RestbusSim,
    LicenseFeature::CaplTranspile,
    LicenseFeature::UdsFlash,
    LicenseFeature::StlAssertions,
    LicenseFeature::CiReports,
    LicenseFeature::TeamHub,
    LicenseFeature::FleetHil,
];

#[derive(Args, Debug)]
pub struct LicenseArgs {
    #[command(subcommand)]
    pub command: LicenseCommand,
}

#[derive(Subcommand, Debug)]
pub enum LicenseCommand {
    /// Inspect the active license from FIELDBENCH_LICENSE or ~/.config/fieldbench/license.key
    Status {
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Verify an offline Ed25519 FB1-... license key immediately (exit 0 if valid, 1 if invalid)
    Verify {
        /// License key string (FB1-<payload>.<signature>)
        key: String,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Verify and persist an Ed25519 license key to ~/.config/fieldbench/license.key (mode 0600)
    Activate {
        /// License key string (FB1-<payload>.<signature>)
        key: String,
        /// Optional custom file path instead of ~/.config/fieldbench/license.key
        #[arg(long)]
        path: Option<PathBuf>,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
    /// Mint a SANDBOX-signed Ed25519 key for local testing (explicitly labeled sandbox)
    MintSandbox {
        /// Licensee email address
        #[arg(long)]
        email: String,
        /// License tier (pro | team | site)
        #[arg(long)]
        tier: String,
        /// Number of licensed seats
        #[arg(long, default_value_t = 1)]
        seats: u32,
        /// Validity window in days (0 = perpetual / no expiry)
        #[arg(long, default_value_t = 365)]
        days: u64,
        /// Optional organization name
        #[arg(long)]
        org: Option<String>,
        /// Emit structured JSON output
        #[arg(long)]
        json: bool,
    },
}

fn parse_tier(raw: &str) -> FbResult<LicenseTier> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "pro" => Ok(LicenseTier::Pro),
        "team" => Ok(LicenseTier::Team),
        "site" | "enterprise" => Ok(LicenseTier::Site),
        "free" | "community" => Ok(LicenseTier::Free),
        other => Err(FbError::Validation(format!(
            "unsupported tier '{other}' (expected pro, team, or site)"
        ))),
    }
}

pub fn run(args: LicenseArgs) -> CliResult {
    match args.command {
        LicenseCommand::Status { json } => cmd_status(json),
        LicenseCommand::Verify { key, json } => cmd_verify(&key, json),
        LicenseCommand::Activate { key, path, json } => cmd_activate(&key, path.as_deref(), json),
        LicenseCommand::MintSandbox {
            email,
            tier,
            seats,
            days,
            org,
            json,
        } => cmd_mint_sandbox(&email, &tier, seats, days, org, json),
    }
}

fn cmd_status(json: bool) -> CliResult {
    let status = load_active_license(now_epoch_s());
    if json {
        print_json(&json!(status))?;
        return Ok(CliOutcome::Ok);
    }

    let source = if std::env::var(ENV_LICENSE_KEY)
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false)
    {
        format!("env:{ENV_LICENSE_KEY}")
    } else {
        default_license_path().display().to_string()
    };

    print_license_status_human(&status, Some(&source));
    Ok(CliOutcome::Ok)
}

fn cmd_verify(key: &str, json: bool) -> CliResult {
    let vk = active_verifying_key()?;
    let status = verify_license_key_with_pubkey(key, &vk, now_epoch_s());

    if json {
        print_json(&json!(status))?;
    } else {
        print_license_status_human(&status, None);
    }

    if status.valid {
        Ok(CliOutcome::Ok)
    } else {
        Ok(CliOutcome::Exit(1))
    }
}

fn cmd_activate(key: &str, custom_path: Option<&Path>, json: bool) -> CliResult {
    let dest = custom_path
        .map(Path::to_path_buf)
        .unwrap_or_else(default_license_path);
    let status = save_license_key(&dest, key, now_epoch_s())?;

    if json {
        let dto = json!({
            "activated": true,
            "path": dest.display().to_string(),
            "status": status,
        });
        print_json(&dto)?;
    } else {
        println!(
            "License Activated: {} | Saved to {} (0600)",
            status.tier.display_name(),
            dest.display()
        );
        if let Some(ref c) = status.claims {
            println!(
                "  Key ID: {} | Licensee: {} | Seats: {}",
                c.key_id, c.email, c.seats
            );
        }
    }

    Ok(CliOutcome::Ok)
}

fn cmd_mint_sandbox(
    email: &str,
    tier_raw: &str,
    seats: u32,
    days: u64,
    org: Option<String>,
    json: bool,
) -> CliResult {
    let tier = parse_tier(tier_raw)?;
    let now = now_epoch_s();
    let expires_at = if days == 0 {
        None
    } else {
        Some(now.saturating_add(days.saturating_mul(86_400)))
    };
    let tier_slug = match tier {
        LicenseTier::Free => "free",
        LicenseTier::Pro => "pro",
        LicenseTier::Team => "team",
        LicenseTier::Site => "site",
    };
    let claims = LicenseClaims {
        key_id: format!("fb_sandbox_{tier_slug}_{now}"),
        tier,
        email: email.trim().to_string(),
        org,
        seats: seats.max(1),
        issued_at: now,
        expires_at,
    };

    let sk = sandbox_signing_key();
    let key = mint_license_key(&sk, &claims)?;
    let warning = "SANDBOX LICENSE KEY — signed with deterministic local sandbox Ed25519 key; for local/CI testing only.".to_string();

    if json {
        let dto = json!({
            "sandbox": true,
            "warning": warning,
            "key": key,
            "claims": claims,
        });
        print_json(&dto)?;
    } else {
        println!("[SANDBOX] {warning}");
        println!("  Tier      : {}", tier.display_name());
        println!("  Email     : {}", claims.email);
        println!("  Seats     : {}", claims.seats);
        println!(
            "  Expires   : {}",
            claims
                .expires_at
                .map(|ts| format!("epoch {ts} ({days} days)"))
                .unwrap_or_else(|| "perpetual".to_string())
        );
        println!("  Key       : {key}");
        println!("  Use via   : export FIELDBENCH_LICENSE=\"{key}\"");
    }

    Ok(CliOutcome::Ok)
}

fn print_license_status_human(status: &LicenseStatus, source: Option<&str>) {
    let effective = TierGate::effective_tier(status);
    println!(
        "Fieldbench License: {} | Valid: {}",
        effective.display_name(),
        if status.valid { "YES" } else { "NO" }
    );
    if let Some(src) = source {
        println!("  Source : {src}");
    }
    println!("  Detail : {}", status.reason);
    if let Some(ref c) = status.claims {
        println!(
            "  Claims : key_id={} | email={} | org={} | seats={} | issued={} | expires={}",
            c.key_id,
            c.email,
            c.org.as_deref().unwrap_or("-"),
            c.seats,
            c.issued_at,
            c.expires_at
                .map(|e| e.to_string())
                .unwrap_or_else(|| "never".to_string())
        );
    }

    let mut tbl = Table::new(&["FEATURE", "STATUS", "REQUIRED_TIER"]);
    for &feat in ALL_FEATURES {
        let unlocked = effective.includes(feat);
        tbl.push(vec![
            TierGate::feature_name(feat).to_string(),
            if unlocked { "ENABLED" } else { "LOCKED" }.to_string(),
            TierGate::required_tier_for(feat).display_name().to_string(),
        ]);
    }
    print!("\n{}", tbl.render());
}
