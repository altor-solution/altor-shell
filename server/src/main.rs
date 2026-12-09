//! altor-server binary entry point.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use altor_server::admin::{self, AdminState, Reset, build_admin_app_with_maintenance};
use altor_server::control::{self, AccountDetail, Control, SetupCodeOutcome, StatusChange};
use altor_server::store::Store;
use altor_server::tenants::{self, TenantRegistry};
use altor_server::api::build_accounts_app_with_maintenance;
use altor_server::auth::{Maintenance, ProxyNet, trust_proxies};
use altor_server::{AccountsState, AppState, build_app};
use axum::Router;
use clap::{Parser, Subcommand};

const DEFAULT_TRASH_GRACE_DAYS: u32 = 30;
/// How often `serve` finishes pending tenant moves and purges expired trash (also at startup).
const TRASH_PURGE_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Parser)]
#[command(name = "altor-server", about = "Self-hosted sync server for altor-shell vaults")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create the access token (printed once) and prepare the database.
    /// With --accounts: prepare an accounts-mode data directory instead.
    Init {
        #[arg(long)]
        data: PathBuf,
        /// Replace an existing token.
        #[arg(long)]
        rotate: bool,
        /// Create an accounts-mode data directory (control database + pepper file).
        #[arg(long, conflicts_with = "rotate")]
        accounts: bool,
        /// Where to create the pepper file (default: <data>/pepper.key).
        #[arg(long, requires = "accounts")]
        pepper_file: Option<PathBuf>,
    },
    /// Run the HTTP server.
    Serve {
        #[arg(long, default_value_t = 1234)]
        port: u16,
        #[arg(long)]
        data: PathBuf,
        #[arg(long, default_value = "127.0.0.1")]
        bind: String,
        /// Accounts mode only: pepper file (default: <data>/pepper.key).
        #[arg(long)]
        pepper_file: Option<PathBuf>,
        /// Accounts mode only: running behind a reverse proxy; client addresses for rate limits
        /// come from X-Forwarded-For.
        #[arg(long)]
        behind_proxy: bool,
        /// With --behind-proxy: comma-separated addresses or CIDR ranges of every proxy in front of
        /// the server, the directly connected one included (e.g. Caddy, a CDN). X-Forwarded-For is
        /// read right to left past them; the first other entry is the client. Default: only the
        /// directly connected proxy is trusted.
        #[arg(long, value_delimiter = ',', requires = "behind_proxy")]
        trusted_proxies: Vec<ProxyNet>,
        /// Accounts mode only: public server URL, stored for setup links.
        #[arg(long)]
        public_url: Option<String>,
        /// Accounts mode only: serve the admin API on this address (off when absent). Bind it
        /// to localhost or a private network, never the public one.
        #[arg(long)]
        admin_bind: Option<SocketAddr>,
        /// Accounts mode only: days a deleted or reset vault stays in trash before it is purged.
        #[arg(long, default_value_t = DEFAULT_TRASH_GRACE_DAYS)]
        trash_grace_days: u32,
    },
    /// Manage accounts (accounts mode).
    User {
        #[command(subcommand)]
        command: UserCommand,
    },
    /// Create the admin API token and print it once (accounts mode).
    AdminToken {
        #[arg(long)]
        data: PathBuf,
        /// Replace an existing admin token.
        #[arg(long)]
        rotate: bool,
    },
    /// Finish pending moves to trash and remove trash entries past the grace period (accounts mode).
    PurgeTrash {
        #[arg(long)]
        data: PathBuf,
        #[arg(long, default_value_t = DEFAULT_TRASH_GRACE_DAYS)]
        trash_grace_days: u32,
    },
}

#[derive(Subcommand)]
enum UserCommand {
    /// Create an account and print its one-time setup code.
    Add {
        login: String,
        #[arg(long)]
        data: PathBuf,
        /// Public server URL, used to print an altor://setup link.
        #[arg(long)]
        public_url: Option<String>,
    },
    /// List accounts.
    List {
        #[arg(long)]
        data: PathBuf,
    },
    /// Block sign-in and revoke every session of an account.
    Disable {
        login: String,
        #[arg(long)]
        data: PathBuf,
    },
    /// Re-enable a disabled account.
    Enable {
        login: String,
        #[arg(long)]
        data: PathBuf,
    },
    /// Delete an account: sign-in blocked, sessions revoked, vault moved to trash until purged.
    Delete {
        login: String,
        #[arg(long)]
        data: PathBuf,
    },
    /// Wipe an account's vault and credentials (forgotten password) and print a new setup code.
    Reset {
        login: String,
        #[arg(long)]
        data: PathBuf,
    },
    /// Replace the setup code of an account still waiting for setup.
    SetupCode {
        login: String,
        #[arg(long)]
        data: PathBuf,
    },
    /// Turn TOTP off for an account whose authenticator is lost.
    TotpOff {
        login: String,
        #[arg(long)]
        data: PathBuf,
    },
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("{msg}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Command::Init { data, accounts: true, pepper_file, .. } => {
            let pepper_file = pepper_file.unwrap_or_else(|| data.join(control::PEPPER_FILE));
            control::init_data_dir(&data, &pepper_file).map_err(|e| e.to_string())?;
            println!("Accounts-mode data directory ready: {}", data.display());
            println!("Back up {} separately from the data directory:", pepper_file.display());
            println!("without it nobody can sign in, and it must not sit in the same backup as the database.");
            println!("Next: altor-server user add <login> --data {}", data.display());
            Ok(())
        }
        Command::Init { data, rotate, .. } => {
            let store = Store::open(&data).map_err(|e| e.to_string())?;
            let token = store.init_token(rotate).map_err(|e| e.to_string())?;
            println!("{token}");
            Ok(())
        }
        Command::Serve {
            port,
            data,
            bind,
            pepper_file,
            behind_proxy,
            trusted_proxies,
            public_url,
            admin_bind,
            trash_grace_days,
        } if is_accounts_dir(&data) => {
            // Held until serve returns: CLI commands that move tenant files refuse meanwhile.
            let _data_dir_lock = lock_for_tenant_files(&data, "only one server can run on a data directory")?;
            // Checked before binding: without the pepper no sign-in can ever succeed.
            let pepper_file = pepper_file.unwrap_or_else(|| data.join(control::PEPPER_FILE));
            let pepper = control::Pepper::load(&pepper_file).map_err(|e| e.to_string())?;
            let control = Control::open(&data.join(control::CONTROL_FILE)).map_err(|e| e.to_string())?;
            if let Some(url) = public_url {
                control.set_public_url(&url).map_err(|e| e.to_string())?;
            }
            let addr: SocketAddr = format!("{bind}:{port}")
                .parse()
                .map_err(|e| format!("invalid bind address {bind}:{port}: {e}"))?;
            let (control, tenants) = (Arc::new(control), Arc::new(TenantRegistry::new(&data)));
            let state = AccountsState {
                control: control.clone(),
                tenants: tenants.clone(),
                pepper: Arc::new(pepper),
                behind_proxy,
            };
            let (app, mut maintenance) = build_accounts_app_with_maintenance(state);
            let app = trust_proxies(app, trusted_proxies);
            let mut admin = None;
            if let Some(addr) = admin_bind {
                let state = AdminState { control: control.clone(), tenants: tenants.clone(), trash_grace_days };
                let (admin_app, forget_idle_clients) = build_admin_app_with_maintenance(state);
                maintenance = maintenance.and_forget(forget_idle_clients);
                admin = Some((admin_app, addr));
            }
            let purge = TrashPurge { control, tenants, grace_days: trash_grace_days };
            serve(app, addr, Some(AccountsTasks { maintenance, admin, purge }))
        }
        Command::Serve { pepper_file: Some(_), .. } => {
            Err("--pepper-file only applies to an accounts-mode data directory".to_owned())
        }
        Command::Serve { behind_proxy: true, .. } | Command::Serve { public_url: Some(_), .. } => {
            Err("--behind-proxy and --public-url only apply to an accounts-mode data directory".to_owned())
        }
        Command::Serve { admin_bind: Some(_), .. } => {
            Err("--admin-bind only applies to an accounts-mode data directory".to_owned())
        }
        Command::Serve { port, data, bind, .. } => {
            let store = Store::open(&data).map_err(|e| e.to_string())?;
            let has_token = store.token_hash().map_err(|e| e.to_string())?.is_some();
            if !has_token {
                return Err(format!(
                    "no access token — run `altor-server init --data {}` first",
                    data.display()
                ));
            }
            let addr: SocketAddr = format!("{bind}:{port}")
                .parse()
                .map_err(|e| format!("invalid bind address {bind}:{port}: {e}"))?;
            serve(build_app(AppState { store: Arc::new(store) }), addr, None)
        }
        Command::User { command } => run_user(command),
        Command::AdminToken { data, rotate } => {
            let token = open_control(&data)?.init_admin_token(rotate).map_err(|e| e.to_string())?;
            // Only the token on stdout, so scripts can capture it as is.
            println!("{token}");
            Ok(())
        }
        Command::PurgeTrash { data, trash_grace_days } => {
            let control = open_control(&data)?;
            let _data_dir_lock = lock_for_tenant_files(&data, "the running server purges trash itself (at startup and every 24 h)")?;
            let report = TenantRegistry::new(&data).purge_trash(&control, trash_grace_days).map_err(|e| e.to_string())?;
            println!(
                "moved to trash: {}, still pending: {}, purged: {}",
                report.moved, report.still_pending, report.purged
            );
            Ok(())
        }
    }
}

/// A directory holding `control.sqlite` is an accounts-mode data dir; any other `--data`
/// keeps the token-mode behaviour.
fn is_accounts_dir(data: &Path) -> bool {
    data.is_dir() && data.join(control::CONTROL_FILE).is_file()
}

/// The data-dir lock, for a command that moves or deletes tenant files. Refused while `serve`
/// runs on `data`: its cached stores and trash timer would race the move. `instead` tells the
/// operator what to use meanwhile.
fn lock_for_tenant_files(data: &Path, instead: &str) -> Result<std::fs::File, String> {
    match tenants::lock_data_dir(data) {
        Ok(Some(lock)) => Ok(lock),
        Ok(None) => Err(format!(
            "{} is in use by a running altor-server (or another command moving vault files); {instead}",
            data.display()
        )),
        Err(e) => Err(format!("cannot lock {}: {e}", data.display())),
    }
}

fn open_control(data: &Path) -> Result<Control, String> {
    if !is_accounts_dir(data) {
        return Err(format!(
            "{} is not an accounts-mode data directory — run `altor-server init --accounts --data {}` first",
            data.display(),
            data.display()
        ));
    }
    Control::open(&data.join(control::CONTROL_FILE)).map_err(|e| e.to_string())
}

fn run_user(command: UserCommand) -> Result<(), String> {
    match command {
        UserCommand::Add { login, data, public_url } => {
            let account = open_control(&data)?.add_account(&login).map_err(|e| e.to_string())?;
            let code = &account.setup_code.code;
            println!("login:      {}", account.login);
            println!("setup code: {code}");
            println!("expires:    {}", format_utc(account.setup_code.expires_at));
            if let Some(url) = public_url {
                println!(
                    "setup link: altor://setup?server={}&login={}&code={code}",
                    query_escape(&url),
                    query_escape(&account.login)
                );
            }
            println!("The setup code is shown only once; hand it to the user over a trusted channel.");
            Ok(())
        }
        UserCommand::List { data } => {
            let accounts = open_control(&data)?.list().map_err(|e| e.to_string())?;
            println!("{:<32} {:<14} {:<17} DEVICES", "LOGIN", "STATUS", "CREATED (UTC)");
            for a in accounts {
                println!("{:<32} {:<14} {:<17} {}", a.login, a.status.as_str(), format_utc(a.created_at), a.devices);
            }
            Ok(())
        }
        UserCommand::Disable { login, data } => {
            let login = control::normalise_login(&login).map_err(|e| e.to_string())?;
            let status = open_control(&data)?.set_status(&login, StatusChange::Disable).map_err(|e| e.to_string())?;
            println!("{}: {} (all sessions revoked)", login, status.as_str());
            Ok(())
        }
        UserCommand::Enable { login, data } => {
            let login = control::normalise_login(&login).map_err(|e| e.to_string())?;
            let status = open_control(&data)?.set_status(&login, StatusChange::Enable).map_err(|e| e.to_string())?;
            println!("{}: {}", login, status.as_str());
            Ok(())
        }
        UserCommand::Delete { login, data } => {
            let control = open_control(&data)?;
            let _data_dir_lock = lock_for_tenant_files(&data, "use the admin API instead: DELETE /admin/v1/accounts/{id}")?;
            let account = find_account(&control, &login)?;
            let deletion = admin::delete_account(&control, &TenantRegistry::new(&data), &account.id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("no account with login {}", account.login))?;
            println!("{}: deleted (all sessions revoked)", account.login);
            if deletion.move_pending {
                println!("The vault file is still in use; the next purge-trash or server start moves it to trash.");
            }
            println!("Its vault stays in trash until purge-trash runs after the grace period.");
            Ok(())
        }
        UserCommand::Reset { login, data } => {
            let control = open_control(&data)?;
            let _data_dir_lock =
                lock_for_tenant_files(&data, "use the admin API instead: POST /admin/v1/accounts/{id}/reset")?;
            let account = find_account(&control, &login)?;
            match admin::reset_account(&control, &TenantRegistry::new(&data), &account.id).map_err(|e| e.to_string())? {
                Reset::Done { setup_code, move_pending, .. } => {
                    println!("{}: reset (vault wiped, all sessions revoked)", account.login);
                    print_setup_code(&control, &account.login, &setup_code.code)?;
                    if move_pending {
                        println!("The old vault file is still in use; registration waits until it is moved to trash.");
                    }
                    Ok(())
                }
                Reset::NotActive => Err(format!("account {} is not active", account.login)),
                Reset::Unknown => Err(format!("no account with login {}", account.login)),
            }
        }
        UserCommand::SetupCode { login, data } => {
            let control = open_control(&data)?;
            let account = find_account(&control, &login)?;
            match control.replace_setup_code(&account.id).map_err(|e| e.to_string())? {
                SetupCodeOutcome::Issued(code) => print_setup_code(&control, &account.login, &code.code),
                SetupCodeOutcome::NotPending(status) => {
                    Err(format!("account {} is {}, not waiting for setup", account.login, status.as_str()))
                }
                SetupCodeOutcome::Unknown => Err(format!("no account with login {}", account.login)),
            }
        }
        UserCommand::TotpOff { login, data } => {
            let login = control::normalise_login(&login).map_err(|e| e.to_string())?;
            open_control(&data)?.totp_off(&login).map_err(|e| e.to_string())?;
            println!("{login}: TOTP off");
            Ok(())
        }
    }
}

fn find_account(control: &Control, raw_login: &str) -> Result<AccountDetail, String> {
    let login = control::normalise_login(raw_login).map_err(|e| e.to_string())?;
    control
        .account_by_login(&login)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("no account with login {login}"))
}

/// Prints a new setup code, with a setup link when the server's public URL is recorded.
fn print_setup_code(control: &Control, login: &str, code: &str) -> Result<(), String> {
    println!("setup code: {code}");
    if let Some(url) = control.public_url().map_err(|e| e.to_string())? {
        println!("setup link: {}", admin::setup_link(&url, login, code));
    }
    println!("The setup code is shown only once; hand it to the user over a trusted channel.");
    Ok(())
}

/// The accounts-mode work `serve` runs beside the public listener.
struct AccountsTasks {
    maintenance: Maintenance,
    /// The admin router and the address it listens on, when `--admin-bind` is given.
    admin: Option<(Router, SocketAddr)>,
    purge: TrashPurge,
}

struct TrashPurge {
    control: Arc<Control>,
    tenants: Arc<TenantRegistry>,
    grace_days: u32,
}

impl TrashPurge {
    /// At startup, then once a day: finishes recorded moves to trash and purges expired entries.
    async fn run(self) {
        let mut tick = tokio::time::interval(TRASH_PURGE_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let (control, tenants, grace_days) = (self.control.clone(), self.tenants.clone(), self.grace_days);
            match tokio::task::spawn_blocking(move || tenants.purge_trash(&control, grace_days)).await {
                Ok(Ok(report)) => tracing::info!(
                    "trash: {} moved, {} still pending, {} purged",
                    report.moved,
                    report.still_pending,
                    report.purged
                ),
                Ok(Err(e)) => tracing::error!("trash purge failed: {e}"),
                Err(e) => tracing::error!("trash purge failed: {e}"),
            }
        }
    }
}

/// Percent-encodes everything except RFC 3986 unreserved characters, so the setup link stays
/// one whitespace-free token and `+`/`@`/`&` in a value cannot be misread.
fn query_escape(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Unix milliseconds as `YYYY-MM-DD HH:MM` (UTC).
fn format_utc(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil-from-days (proleptic Gregorian), Howard Hinnant's algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02} {:02}:{:02}", rem / 3600, rem % 3600 / 60)
}

#[tokio::main]
async fn serve(app: Router, addr: SocketAddr, accounts: Option<AccountsTasks>) -> Result<(), String> {
    tracing_subscriber::fmt().init();
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("cannot bind {addr}: {e}"))?;
    tracing::info!("listening on {addr}");
    if let Some(tasks) = accounts {
        if let Some((admin_app, admin_addr)) = tasks.admin {
            let admin_listener = tokio::net::TcpListener::bind(admin_addr)
                .await
                .map_err(|e| format!("cannot bind admin address {admin_addr}: {e}"))?;
            tracing::info!("admin API listening on {admin_addr}");
            tokio::spawn(async move {
                // The peer address keys the admin rate limit.
                let served =
                    axum::serve(admin_listener, admin_app.into_make_service_with_connect_info::<SocketAddr>())
                        .with_graceful_shutdown(shutdown_signal())
                        .await;
                if let Err(e) = served {
                    tracing::error!("admin API server error: {e}");
                }
            });
        }
        tokio::spawn(tasks.maintenance.run());
        tokio::spawn(tasks.purge.run());
    }
    // The peer address feeds the accounts-mode rate limits.
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|e| format!("server error: {e}"))
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
