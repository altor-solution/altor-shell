//! altor-server binary entry point.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use altor_server::store::Store;
use altor_server::{AppState, build_app};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "altor-server", about = "Self-hosted sync server for altor-shell vaults")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create the access token (printed once) and prepare the database.
    Init {
        #[arg(long)]
        data: PathBuf,
        /// Replace an existing token.
        #[arg(long)]
        rotate: bool,
    },
    /// Run the HTTP server.
    Serve {
        #[arg(long, default_value_t = 1234)]
        port: u16,
        #[arg(long)]
        data: PathBuf,
        #[arg(long, default_value = "127.0.0.1")]
        bind: String,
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
        Command::Init { data, rotate } => {
            let store = Store::open(&data).map_err(|e| e.to_string())?;
            let token = store.init_token(rotate).map_err(|e| e.to_string())?;
            println!("{token}");
            Ok(())
        }
        Command::Serve { port, data, bind } => {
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
            serve(Arc::new(store), addr)
        }
    }
}

#[tokio::main]
async fn serve(store: Arc<Store>, addr: SocketAddr) -> Result<(), String> {
    tracing_subscriber::fmt().init();
    let app = build_app(AppState { store });
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("cannot bind {addr}: {e}"))?;
    tracing::info!("listening on {addr}");
    axum::serve(listener, app)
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
