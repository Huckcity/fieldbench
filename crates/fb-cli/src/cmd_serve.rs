use crate::output::{CliOutcome, CliResult};
use clap::Args;
use fb_core::{FbError, FbResult};
use fb_hub::HubConfig;
use fb_license::assert_not_live_stripe_key;
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Args, Debug)]
pub struct ServeArgs {
    /// HTTP/WebSocket bind address (env: FIELDBENCH_BIND)
    #[arg(long)]
    pub bind: Option<String>,

    /// SQLite database path (env: FIELDBENCH_DB)
    #[arg(long)]
    pub db: Option<PathBuf>,

    /// Static frontend asset directory (env: FIELDBENCH_STATIC_DIR)
    #[arg(long = "static")]
    pub static_dir: Option<PathBuf>,

    /// Disable static frontend file serving
    #[arg(long)]
    pub no_static: bool,

    /// Stripe API base URL (env: STRIPE_API)
    #[arg(long)]
    pub stripe_api: Option<String>,

    /// Stripe API secret/restricted key (env: STRIPE_KEY)
    #[arg(long)]
    pub stripe_key: Option<String>,

    /// Optional Stripe-Context header value (env: STRIPE_CONTEXT)
    #[arg(long)]
    pub stripe_context: Option<String>,

    /// Stripe webhook signing secret whsec_... (env: STRIPE_WEBHOOK_SECRET)
    #[arg(long)]
    pub stripe_webhook_secret: Option<String>,

    /// Explicitly allow Stripe live-mode keys (env: FIELDBENCH_ALLOW_LIVE_STRIPE=1)
    #[arg(long)]
    pub allow_live_stripe: bool,

    /// Base64url 32-byte Ed25519 license signing seed (env: FIELDBENCH_SIGNING_KEY_B64)
    #[arg(long)]
    pub signing_key_b64: Option<String>,

    /// JSON map of Stripe payment-link/price IDs -> tier ("pro"|"team"|"site") (env: FIELDBENCH_PLANS)
    #[arg(long)]
    pub plans_json: Option<String>,

    /// JSON map of tier -> public Stripe buy link URL (env: FIELDBENCH_BUY_LINKS)
    #[arg(long)]
    pub buy_links_json: Option<String>,

    /// Per-minute IP rate limit (0 disables)
    #[arg(long)]
    pub rate_limit_per_min: Option<u32>,
}

fn env_non_empty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn env_truthy(name: &str) -> bool {
    matches!(
        env_non_empty(name)
            .map(|s| s.to_ascii_lowercase())
            .as_deref(),
        Some("1" | "true" | "yes" | "on")
    )
}

fn parse_string_map(label: &str, raw: &str) -> FbResult<BTreeMap<String, String>> {
    serde_json::from_str::<BTreeMap<String, String>>(raw).map_err(|e| {
        FbError::Validation(format!(
            "invalid JSON object for {label} (expected map of string -> string): {e}"
        ))
    })
}

pub fn build_hub_config(args: &ServeArgs) -> FbResult<HubConfig> {
    let defaults = HubConfig::default();

    let bind_addr = args
        .bind
        .clone()
        .or_else(|| env_non_empty("FIELDBENCH_BIND"))
        .unwrap_or(defaults.bind_addr);

    let db_path = args
        .db
        .clone()
        .or_else(|| env_non_empty("FIELDBENCH_DB").map(PathBuf::from))
        .unwrap_or(defaults.db_path);

    let static_dir = if args.no_static {
        None
    } else if let Some(ref d) = args.static_dir {
        Some(d.clone())
    } else if let Some(env_dir) = env_non_empty("FIELDBENCH_STATIC_DIR") {
        Some(PathBuf::from(env_dir))
    } else {
        defaults.static_dir
    };

    let stripe_api_base = args
        .stripe_api
        .clone()
        .or_else(|| env_non_empty("STRIPE_API"))
        .unwrap_or(defaults.stripe_api_base);

    let stripe_key = args
        .stripe_key
        .clone()
        .or_else(|| env_non_empty("STRIPE_KEY"));

    let stripe_context = args
        .stripe_context
        .clone()
        .or_else(|| env_non_empty("STRIPE_CONTEXT"));

    let stripe_webhook_secret = args
        .stripe_webhook_secret
        .clone()
        .or_else(|| env_non_empty("STRIPE_WEBHOOK_SECRET"));

    let allow_live_stripe = args.allow_live_stripe || env_truthy("FIELDBENCH_ALLOW_LIVE_STRIPE");

    // Enforce the live Stripe key family guard right at CLI entry before touching fb-hub.
    if let Some(ref key) = stripe_key {
        assert_not_live_stripe_key(key, allow_live_stripe)?;
    }

    let signing_key_b64 = args
        .signing_key_b64
        .clone()
        .or_else(|| env_non_empty("FIELDBENCH_SIGNING_KEY_B64"));

    let stripe_plans = match args
        .plans_json
        .clone()
        .or_else(|| env_non_empty("FIELDBENCH_PLANS"))
    {
        Some(raw) => parse_string_map("--plans-json / FIELDBENCH_PLANS", &raw)?,
        None => defaults.stripe_plans,
    };

    let buy_links = match args
        .buy_links_json
        .clone()
        .or_else(|| env_non_empty("FIELDBENCH_BUY_LINKS"))
    {
        Some(raw) => parse_string_map("--buy-links-json / FIELDBENCH_BUY_LINKS", &raw)?,
        None => defaults.buy_links,
    };

    let rate_limit_per_min = args
        .rate_limit_per_min
        .or_else(|| {
            env_non_empty("FIELDBENCH_RATE_LIMIT_PER_MIN").and_then(|s| s.parse::<u32>().ok())
        })
        .unwrap_or(defaults.rate_limit_per_min);

    Ok(HubConfig {
        bind_addr,
        db_path,
        static_dir,
        stripe_api_base,
        stripe_key,
        stripe_context,
        stripe_webhook_secret,
        allow_live_stripe,
        stripe_plans,
        signing_key_b64,
        buy_links,
        rate_limit_per_min,
    })
}

pub fn run(args: ServeArgs) -> CliResult {
    let config = build_hub_config(&args)?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(fb_hub::serve(config))?;
    Ok(CliOutcome::Ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_args() -> ServeArgs {
        ServeArgs {
            bind: None,
            db: None,
            static_dir: None,
            no_static: false,
            stripe_api: None,
            stripe_key: None,
            stripe_context: None,
            stripe_webhook_secret: None,
            allow_live_stripe: false,
            signing_key_b64: None,
            plans_json: None,
            buy_links_json: None,
            rate_limit_per_min: None,
        }
    }

    #[test]
    fn build_hub_config_parses_cli_flags_and_json_maps() {
        let mut args = empty_args();
        args.bind = Some("0.0.0.0:9090".to_string());
        args.db = Some(PathBuf::from("/tmp/hub.sqlite"));
        args.static_dir = Some(PathBuf::from("/srv/web"));
        args.stripe_api = Some("http://127.0.0.1:12111".to_string());
        args.stripe_key = Some("sk_test_sandbox_12345".to_string());
        args.plans_json = Some(r#"{"plink_pro":"pro","plink_team":"team"}"#.to_string());
        args.buy_links_json = Some(r#"{"pro":"https://buy.stripe.com/test_pro"}"#.to_string());
        args.rate_limit_per_min = Some(500);

        let cfg = build_hub_config(&args).expect("valid config");
        assert_eq!(cfg.bind_addr, "0.0.0.0:9090");
        assert_eq!(cfg.db_path, PathBuf::from("/tmp/hub.sqlite"));
        assert_eq!(cfg.static_dir, Some(PathBuf::from("/srv/web")));
        assert_eq!(cfg.stripe_api_base, "http://127.0.0.1:12111");
        assert_eq!(
            cfg.stripe_plans.get("plink_pro").map(String::as_str),
            Some("pro")
        );
        assert_eq!(
            cfg.buy_links.get("pro").map(String::as_str),
            Some("https://buy.stripe.com/test_pro")
        );
        assert_eq!(cfg.rate_limit_per_min, 500);
    }

    #[test]
    fn build_hub_config_blocks_live_stripe_key_unless_allowed() {
        let mut args = empty_args();
        args.stripe_key = Some(concat!("sk_", "live_", "secret_value_should_not_pass").to_string());
        let err = build_hub_config(&args).expect_err("must block live key");
        assert!(err.to_string().contains("blocked live Stripe key"));

        args.allow_live_stripe = true;
        assert!(build_hub_config(&args).is_ok());
    }
}
