//! tunshare - VPN Sharing TUI for macOS
//!
//! Routes internet traffic through a VPN and shares it via LAN to connected devices.
//! Uses macOS's pf (packet filter) firewall for NAT.

mod app;
mod config;
mod doctor;
mod error;
mod health;
mod logging;
mod session;
mod status;
mod system;
mod ui;

use std::io;
use std::panic;
use std::time::Duration;

use anyhow::{Context, Result};
use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout},
    Terminal,
};

use app::{App, AppState};
use ui::{
    debug::render_debug_panel,
    interface_select::{render_lan_selection, render_vpn_selection},
    main_menu::{
        render_connection_info, render_dns_edit, render_header, render_main_menu, render_mtu_edit,
        render_separator,
    },
    status::{render_help, render_loading_indicator, render_status_panel},
};

#[tokio::main]
async fn main() -> Result<()> {
    // Parse minimal CLI flags before doing anything else. Useful for
    // `brew test`, scripting, and not requiring sudo just to print --version.
    let mut args = std::env::args().skip(1);
    if let Some(arg) = args.next() {
        match arg.as_str() {
            "-V" | "--version" => {
                println!("tunshare {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            "--doctor" => {
                return run_doctor_cli().await;
            }
            "status" | "--status" => {
                let rest: Vec<String> = args.collect();
                return run_status_cli(rest).await;
            }
            other => {
                eprintln!("tunshare: unknown argument: {other}");
                eprintln!();
                print_help();
                std::process::exit(2);
            }
        }
    }

    // Check for root privileges
    if !is_root() {
        eprintln!("Error: This program must be run as root (sudo).");
        eprintln!("Usage: sudo tunshare");
        std::process::exit(1);
    }

    // Set up panic hook to restore terminal on panic
    let original_hook = panic::take_hook();
    panic::set_hook(Box::new(move |panic_info| {
        // Restore terminal
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
        original_hook(panic_info);
    }));

    // Run the app
    let result = run_app().await;

    // Restore terminal on exit
    disable_raw_mode()?;
    execute!(io::stdout(), LeaveAlternateScreen)?;

    result
}

fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

fn print_help() {
    println!(
        "tunshare {} - VPN sharing TUI for macOS

USAGE:
    sudo tunshare                     Launch the TUI (requires root)
    sudo tunshare status              Live sharing snapshot
    sudo tunshare status --check NAME Probe Block / WAN bypass for NAME

OPTIONS:
    -h, --help              Show this help and exit
    -V, --version           Print version and exit
        --doctor            Run diagnostic checks and exit (non-zero on failure)
    status                  Live sharing inspect (pf, process, lists)
        --check NAME        Resolve NAME via LAN DNS and verify bypass table

Routes internet traffic through a VPN and shares it via LAN.
Project home: {}",
        env!("CARGO_PKG_VERSION"),
        env!("CARGO_PKG_HOMEPAGE"),
    );
}

/// CLI mirror of the in-app Doctor screen.
///
/// Exits 0 when no checks fail, 1 otherwise. Some checks need root —
/// without it they degrade to warnings rather than hard failures, so the
/// command remains useful for non-root scripting (e.g. CI smoke tests).
async fn run_doctor_cli() -> Result<()> {
    use doctor::CheckStatus;

    let results = doctor::run_checks().await;
    let summary = doctor::CheckSummary::from_results(&results);

    for r in &results {
        let label = match &r.status {
            CheckStatus::Pass => " OK ",
            CheckStatus::Warn { .. } => "WARN",
            CheckStatus::Fail { .. } => "FAIL",
        };
        println!("[{label}] {}", r.name);
        for line in r.detail.lines() {
            println!("       {line}");
        }
        match &r.status {
            CheckStatus::Warn { hint } | CheckStatus::Fail { hint } => {
                println!("       hint: {hint}");
            }
            CheckStatus::Pass => {}
        }
    }

    println!();
    println!(
        "{} checks · {} pass · {} warn · {} fail",
        summary.total(),
        summary.pass,
        summary.warn,
        summary.fail,
    );

    if summary.fail > 0 {
        std::process::exit(1);
    }
    Ok(())
}

async fn run_status_cli(args: Vec<String>) -> Result<()> {
    match crate::status::run_status_cli(args).await {
        Ok(()) => Ok(()),
        Err(error) => {
            let text = error.to_string();
            eprintln!("tunshare: {text}");
            if text.contains("unknown argument") || text.contains("--check needs") {
                eprintln!();
                print_help();
                std::process::exit(2);
            }
            Err(error.into())
        }
    }
}

async fn run_app() -> Result<()> {
    // Setup terminal
    enable_raw_mode().context("Failed to enable raw mode")?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen).context("Failed to enter alternate screen")?;

    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend).context("Failed to create terminal")?;

    // Create app state
    let mut app = App::new();

    // Install file logging before anything else logs so the startup
    // sequence is captured on disk.
    app.file_log = logging::init();
    let log_path = app
        .file_log
        .as_ref()
        .map(|file_log| file_log.path().display().to_string());
    match log_path {
        Some(path) => app.log_info(format!("Log dir → {path}")),
        None => app.log_warning("File logging unavailable"),
    }

    // Main loop using tokio for non-blocking event polling
    let mut interval = tokio::time::interval(Duration::from_millis(50));

    loop {
        // Poll for async operation results
        app.poll_async_results();

        // Draw UI
        terminal.draw(|frame| {
            let size = frame.area();

            // Calculate log panel height based on expansion state
            let log_height = if app.logs_expanded { 24 } else { 11 };

            // Main layout - new structure
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(1),          // Header (single line)
                    Constraint::Length(1),          // Separator
                    Constraint::Min(12),            // Main content
                    Constraint::Length(log_height), // Logs (collapsed/expanded)
                    Constraint::Length(1),          // Help
                ])
                .split(size);

            // Render header (single line)
            render_header(frame, chunks[0], &app);

            // Render separator
            render_separator(frame, chunks[1]);

            // Render main content based on state
            match app.state {
                AppState::Menu => {
                    if app.is_sharing() {
                        if !app.show_debug {
                            render_connection_info(frame, chunks[2], &app);
                        }
                    } else {
                        render_main_menu(frame, chunks[2], &app);
                    }
                }
                AppState::SelectingVpn => {
                    render_vpn_selection(frame, chunks[2], &app);
                }
                AppState::SelectingProxy => {
                    ui::proxy_select::render_proxy_selection(frame, chunks[2], &app);
                }
                AppState::EnteringProxy => {
                    ui::proxy_select::render_proxy_input(frame, chunks[2], &app);
                }
                AppState::SelectingLan => {
                    render_lan_selection(frame, chunks[2], &app);
                }
                AppState::Active => {
                    if !app.show_debug {
                        render_connection_info(frame, chunks[2], &app);
                    }
                }
                AppState::Doctor => {
                    ui::doctor::render_doctor(frame, chunks[2], &app);
                }
                AppState::EditingDns => {
                    render_main_menu(frame, chunks[2], &app);
                    render_dns_edit(frame, chunks[2], &app);
                }
                AppState::EditingMtu => {
                    render_main_menu(frame, chunks[2], &app);
                    render_mtu_edit(frame, chunks[2], &app);
                }
                AppState::InstallDnsmasq => {
                    render_main_menu(frame, chunks[2], &app);
                    ui::install_modal::render_install_dnsmasq(frame, chunks[2], &app);
                }
                AppState::PreflightBlocked => {
                    render_main_menu(frame, chunks[2], &app);
                    ui::preflight_modal::render_preflight(frame, chunks[2], &app);
                }
                AppState::ViewingLists => {
                    ui::lists::render_lists(frame, chunks[2], &app);
                }
            }

            // Render loading indicator if operation is pending
            if let Some(pending_op) = &app.pending_op {
                render_loading_indicator(
                    frame,
                    chunks[2],
                    pending_op.display(),
                    app.pending_elapsed(),
                );
            }

            // Render debug panel overlay if enabled
            if app.show_debug {
                if let Some(debug_info) = &app.debug_info {
                    render_debug_panel(frame, chunks[2], debug_info);
                }
            }

            // Render logs (with expansion state)
            let log_lines = chunks[3].height.saturating_sub(1) as usize;
            render_status_panel(frame, chunks[3], &app.logs, log_lines, app.logs_expanded);

            // Render help
            render_help(frame, chunks[4], app.help_text());
        })?;

        // Handle events with non-blocking poll
        tokio::select! {
            _ = interval.tick() => {
                // Check for crossterm events
                if event::poll(Duration::from_millis(0))? {
                    if let Event::Key(key) = event::read()? {
                        // Only handle key press events (not release)
                        if key.kind == KeyEventKind::Press {
                            // Global quit on Ctrl+C
                            if key.code == KeyCode::Char('c')
                                && key.modifiers.contains(event::KeyModifiers::CONTROL)
                            {
                                break;
                            }

                            app.handle_key(key.code);

                            if app.should_quit && app.pending_op.is_none() {
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(())
}
