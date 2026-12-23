//! `yan` — the Yanta command-line interface.

mod cli;
mod ui;

use clap::{CommandFactory, Parser};
use cli::*;
use serde::Serialize;
use std::path::{Path, PathBuf};
use ui::{TermPrompter, Ui};
use yanta_core::{
    choose_layout, human_bytes, BackendChoice, Error, InstallOpts, ListKind, Options, Plan,
    Prompter, RepoAddOpts, Result, Yanta,
};

fn main() {
    let args = expand_aliases(std::env::args().collect());
    let cli = Cli::parse_from(args);
    let level = match (cli.global.quiet, cli.global.verbose) {
        (true, _) => "error",
        (_, 0) => "warn",
        (_, 1) => "info",
        _ => "debug",
    };
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("YANTA_LOG")
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(level)),
        )
        .with_writer(std::io::stderr)
        .without_time()
        .try_init();
    let g = cli.global.clone();
    let ui = Ui::new(g.json, g.quiet, g.monochrome, g.non_interactive);
    let code = match run(cli, ui) {
        Ok(code) => code,
        Err(e) => {
            if ui.json {
                println!(
                    "{}",
                    serde_json::json!({"ok": false, "error": e.to_string(), "code": e.exit_code()})
                );
            } else {
                eprintln!("{} {e}", ui.red("error:"));
            }
            e.exit_code()
        }
    };
    std::process::exit(code);
}

const BUILTIN: &[&str] = &[
    "install",
    "i",
    "add",
    "remove",
    "rm",
    "uninstall",
    "purge",
    "update",
    "upgrade",
    "up",
    "search",
    "s",
    "info",
    "list",
    "ls",
    "autoremove",
    "clean",
    "doctor",
    "repair",
    "verify",
    "history",
    "rollback",
    "pin",
    "unpin",
    "hold",
    "unhold",
    "download",
    "depends",
    "graph",
    "why",
    "audit",
    "benchmark",
    "repo",
    "build",
    "init",
    "publish",
    "lock",
    "sync",
    "env",
    "export",
    "import",
    "self-update",
    "version",
    "key",
    "config",
    "completions",
    "manpages",
    "help",
];

/// Expand `[aliases]` from yanta.conf (`up = "upgrade --security"`).
fn expand_aliases(args: Vec<String>) -> Vec<String> {
    let mut root = None;
    let mut user = false;
    let mut idx = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => {
                root = args.get(i + 1).map(PathBuf::from);
                i += 1;
            }
            "--user" => user = true,
            "--wait-lock" => i += 1,
            a if a.starts_with('-') => {}
            _ => {
                idx = Some(i);
                break;
            }
        }
        i += 1;
    }
    let Some(idx) = idx else { return args };
    if BUILTIN.contains(&args[idx].as_str()) {
        return args;
    }
    let layout = choose_layout(root, user, false);
    let cfg = yanta_core::Config::load(&layout.config_file()).unwrap_or_default();
    match cfg.aliases.get(&args[idx]) {
        Some(exp) => {
            let mut out = args[..idx].to_vec();
            out.extend(exp.split_whitespace().map(String::from));
            out.extend(args[idx + 1..].iter().cloned());
            out
        }
        None => args,
    }
}

fn options(g: &Global, ui: &Ui) -> Options {
    Options {
        assume_yes: g.yes,
        interactive: ui.interactive,
        dry_run: g.dry_run,
        offline: g.offline,
        allow_untrusted: g.allow_untrusted,
        allow_scripts: g.allow_scripts,
        no_scripts: g.no_scripts,
        allow_vulnerable: g.allow_vulnerable,
        wait_lock_secs: g.wait_lock,
        progress: ui.interactive && !g.quiet,
        verbose: g.verbose,
        command_line: std::env::args().collect::<Vec<_>>().join(" "),
    }
}

fn open(g: &Global, ui: &Ui) -> Result<Yanta> {
    let layout = choose_layout(g.root.clone(), g.user, g.system);
    let y = Yanta::open(layout, options(g, ui))?;
    for w in &y.warnings {
        ui.warn(w);
    }
    Ok(y)
}

fn emit<T: Serialize>(ui: &Ui, data: &T, warnings: &[String]) {
    if ui.json {
        println!(
            "{}",
            serde_json::to_string_pretty(
                &serde_json::json!({"ok": true, "data": data, "warnings": warnings})
            )
            .unwrap()
        );
    }
}

fn flush_warnings(y: &mut Yanta, ui: &Ui) -> Vec<String> {
    let w: Vec<String> = std::mem::take(&mut y.warnings);
    if !ui.json {
        for x in &w {
            ui.warn(x);
        }
    }
    w
}

fn backend_label(plan: &Plan) -> String {
    let mut b: Vec<String> = plan.items.iter().map(|i| i.backend.clone()).collect();
    b.sort();
    b.dedup();
    if b.is_empty() {
        "yanta".into()
    } else {
        b.join(" + ")
    }
}

fn render_plan(y: &Yanta, ui: &Ui, plan: &Plan) {
    if ui.json || ui.quiet {
        return;
    }
    let s = &y.system;
    ui.ok(&format!(
        "System detected: {} ({}, {}{})",
        s.name,
        s.arch,
        s.libc,
        s.libc_version
            .as_ref()
            .map(|v| format!(" {v}"))
            .unwrap_or_default()
    ));
    ui.ok(&format!("Backend selected: {}", backend_label(plan)));
    if plan.items.iter().any(|i| i.backend == "yanta") {
        ui.ok(&format!(
            "Dependencies resolved ({} change{})",
            plan.items.len(),
            if plan.items.len() == 1 { "" } else { "s" }
        ));
    }
    let rows: Vec<Vec<String>> = plan
        .items
        .iter()
        .map(|i| {
            let ver = match (&i.from, &i.to) {
                (Some(f), Some(t)) => format!("{f} → {t}"),
                (None, Some(t)) => t.clone(),
                (Some(f), None) => f.clone(),
                (None, None) => "-".into(),
            };
            let action = match i.action.as_str() {
                "install" => ui.green("install"),
                "remove" | "purge" => ui.red(&i.action),
                "upgrade" => ui.cyan("upgrade"),
                "downgrade" => ui.yellow("downgrade"),
                a => a.to_string(),
            };
            let mut why = i.reason.clone();
            if !i.advisories.is_empty() {
                why = format!("{why} ⚠ {}", i.advisories.join(", "));
            }
            vec![
                action,
                i.name.clone(),
                ver,
                i.repo.clone(),
                if i.download_size > 0 {
                    human_bytes(i.download_size)
                } else {
                    "-".into()
                },
                why,
            ]
        })
        .collect();
    println!();
    ui.table(
        &["ACTION", "PACKAGE", "VERSION", "SOURCE", "SIZE", "REASON"],
        &rows,
    );
    for sd in &plan.system_deps {
        ui.line(&format!(
            "  system dependency {} → {} ({}) required by {}",
            sd.logical,
            sd.native,
            if sd.installed {
                ui.green("installed")
            } else {
                ui.yellow("missing")
            },
            sd.required_by
        ));
    }
    for a in &plan.native {
        ui.line(&format!(
            "\n{} {} via {}:",
            ui.bold("Native"),
            a.operation,
            a.backend
        ));
        for c in &a.commands {
            ui.line(&format!("  $ {c}"));
        }
        for n in &a.notes {
            ui.note(n);
        }
        let rb = match &a.rollback {
            yanta_core::backends::RollbackSupport::Full(d) => format!("full — {d}"),
            yanta_core::backends::RollbackSupport::Partial(d) => format!("partial — {d}"),
            yanta_core::backends::RollbackSupport::None(d) => format!("none — {d}"),
        };
        ui.line(&format!("  {} {rb}", ui.dim("rollback:")));
    }
    if plan.download_bytes > 0 || plan.installed_delta != 0 {
        let delta = if plan.installed_delta >= 0 {
            format!("+{}", human_bytes(plan.installed_delta as u64))
        } else {
            format!("-{}", human_bytes(plan.installed_delta.unsigned_abs()))
        };
        ui.line(&format!(
            "\nDownload: {}   Disk usage: {delta}",
            human_bytes(plan.download_bytes)
        ));
    }
    for w in &plan.warnings {
        ui.warn(w);
    }
    for n in &plan.notes {
        ui.note(n);
    }
}

/// Confirm and commit a plan; shared by install/remove/upgrade/autoremove/import.
fn execute(
    y: &mut Yanta,
    ui: &Ui,
    plan: Plan,
    verified_local: Vec<yanta_core::security::PackageVerification>,
) -> Result<i32> {
    render_plan(y, ui, &plan);
    if plan.is_empty() {
        if ui.json {
            emit(ui, &serde_json::json!({"plan": plan, "report": null}), &[]);
        } else if plan.notes.is_empty() {
            ui.ok("Nothing to do.");
        }
        return Ok(0);
    }
    if y.opts.dry_run {
        emit(ui, &serde_json::json!({"plan": plan, "dry_run": true}), &[]);
        ui.note("dry run: no changes were made");
        return Ok(0);
    }
    if !y.opts.assume_yes {
        if !ui.interactive {
            return Err(Error::User(
                "refusing to change the system non-interactively without --yes".into(),
            ));
        }
        println!();
        if !(TermPrompter { ui: *ui }).confirm("Proceed?", true) {
            ui.line("Aborted.");
            return Ok(1);
        }
    }
    let plan_json = serde_json::to_value(&plan).unwrap_or_default();
    let report = y.commit(plan, &TermPrompter { ui: *ui })?;
    if ui.json {
        emit(
            ui,
            &serde_json::json!({"plan": plan_json, "report": report}),
            &report.warnings,
        );
        return Ok(0);
    }
    let all_verified: Vec<_> = verified_local
        .iter()
        .chain(report.verified_packages.iter())
        .collect();
    if !all_verified.is_empty() {
        let signed = all_verified.iter().filter(|v| v.trusted()).count();
        if signed == all_verified.len() {
            ui.ok(&format!(
                "Package signatures verified ({signed}/{})",
                all_verified.len()
            ));
        } else {
            ui.warn(&format!(
                "{} of {} packages installed without a trusted signature",
                all_verified.len() - signed,
                all_verified.len()
            ));
        }
    }
    if let Some(s) = &report.snapshot {
        ui.ok(&format!("Snapshot taken: {s}"));
    }
    for n in &report.native {
        ui.ok(&format!(
            "{} {} via {} ({})",
            n.operation,
            n.packages.join(" "),
            n.backend,
            n.status
        ));
        ui.info(&format!("Transaction #{:04} recorded.", n.transaction));
    }
    if let Some(t) = &report.yanta {
        for h in &t.hooks {
            let iso = h
                .isolation
                .map(|i| {
                    format!(
                        " [{}]",
                        serde_json::to_value(i).unwrap().as_str().unwrap_or("")
                    )
                })
                .unwrap_or_default();
            if h.status == "ok" {
                ui.ok(&format!("{} {} script ran{iso}", h.package, h.kind));
            } else {
                ui.warn(&format!("{} {} script {}", h.package, h.kind, h.status));
            }
        }
        for w in &t.warnings {
            ui.warn(w);
        }
        if t.verified {
            ui.ok("Installation verified");
        }
        if t.deduplicated_bytes > 0 {
            ui.note(&format!(
                "deduplicated {}",
                human_bytes(t.deduplicated_bytes)
            ));
        }
        if t.id > 0 {
            ui.info(&format!(
                "Transaction #{:04} committed (generation {} → {}).",
                t.id, t.gen_from, t.gen_to
            ));
        }
        if t.gen_from == 0 && t.gen_to > 0 {
            let bin = y.layout.profile().join("bin");
            if !std::env::var("PATH")
                .unwrap_or_default()
                .split(':')
                .any(|p| Path::new(p) == bin)
            {
                ui.note(&format!(
                    "add {} to your PATH: eval \"$(yan{} env)\"",
                    bin.display(),
                    if y.layout.scope == yanta_core::store::Scope::User {
                        " --user"
                    } else {
                        ""
                    }
                ));
            }
        }
    }
    for w in &report.warnings {
        ui.warn(w);
    }
    Ok(0)
}

fn print_sync_results(
    ui: &Ui,
    results: &[std::result::Result<yanta_core::repository::SyncReport, String>],
) -> bool {
    let mut ok = true;
    for r in results {
        match r {
            Ok(s) => ui.ok(&format!(
                "{}: index v{} ({} packages){} — signed by {}{}",
                s.name,
                s.version,
                s.packages,
                if s.unchanged { ", unchanged" } else { "" },
                s.signed_by.join(", "),
                if s.delegated_keys > 0 {
                    format!(", {} delegated publisher key(s)", s.delegated_keys)
                } else {
                    String::new()
                }
            )),
            Err(e) => {
                ok = false;
                ui.warn(e)
            }
        }
    }
    ok
}

fn run(cli: Cli, ui: Ui) -> Result<i32> {
    let g = cli.global.clone();
    match cli.command {
        Command::Version => {
            let info = serde_json::json!({
                "version": yanta_core::VERSION,
                "target": format!("{}-linux", std::env::consts::ARCH),
                "package_format": 1,
                "index_format": yanta_core::repository::INDEX_FORMAT,
            });
            if ui.json {
                emit(&ui, &info, &[]);
            } else {
                println!(
                    "yan {} ({}-linux)",
                    yanta_core::VERSION,
                    std::env::consts::ARCH
                );
            }
            Ok(0)
        }
        Command::Completions { shell } => {
            clap_complete::generate(shell, &mut Cli::command(), "yan", &mut std::io::stdout());
            Ok(0)
        }
        Command::Manpages { dir } => {
            std::fs::create_dir_all(&dir)?;
            let cmd = Cli::command();
            let mut n = 0;
            let mut write = |c: &clap::Command, name: String| -> Result<()> {
                let mut buf = Vec::new();
                clap_mangen::Man::new(c.clone().name(name.clone())).render(&mut buf)?;
                std::fs::write(dir.join(format!("{name}.1")), buf)?;
                n += 1;
                Ok(())
            };
            write(&cmd, "yan".into())?;
            for sc in cmd.get_subcommands() {
                write(sc, format!("yan-{}", sc.get_name()))?;
            }
            ui.ok(&format!("wrote {n} man pages to {}", dir.display()));
            Ok(0)
        }
        Command::Init { name, path } => {
            let dir = path.unwrap_or_else(|| PathBuf::from(&name));
            let files = yanta_core::builder::init(&dir, &name)?;
            emit(&ui, &files, &[]);
            ui.ok(&format!("created {} in {}", name, dir.display()));
            ui.info(&format!("  next: cd {} && yan build", dir.display()));
            Ok(0)
        }
        Command::Build {
            path,
            release,
            target,
            key,
            no_sign,
            out,
            force,
            network,
        } => {
            let kp = if no_sign {
                None
            } else {
                match key.as_deref() {
                    Some(k) => Some(load_key(k)?),
                    None => {
                        let d = yanta_core::Yanta::keys_dir_user().join("default.key");
                        if d.exists() {
                            Some(yanta_core::security::KeyPair::load(&d)?)
                        } else {
                            ui.warn("no signing key found; building an unsigned package (create one with `yan key generate`)");
                            None
                        }
                    }
                }
            };
            let opts = yanta_core::builder::BuildOptions {
                release,
                target,
                out_dir: out,
                force,
                require_sandbox: false,
                allow_network: network,
                stream_output: g.verbose > 0,
                compression_level: None,
            };
            let r = yanta_core::builder::build(&path, &opts, kp.as_ref())?;
            emit(&ui, &r, &[]);
            ui.ok(&format!(
                "{} {} ({}) → {}{}",
                r.name,
                r.version,
                r.arch,
                r.package.path.display(),
                if r.cached { " [cached]" } else { "" }
            ));
            ui.info(&format!(
                "  sha256 {}  size {}  installed {}  signed by {}",
                r.package.sha256,
                human_bytes(r.package.size),
                human_bytes(r.package.installed_size),
                r.package.signed_by.as_deref().unwrap_or("nobody")
            ));
            Ok(0)
        }
        Command::Repo(RepoCmd::Index {
            dir,
            name,
            keys,
            ttl_days,
            require_trusted,
        }) => {
            let kps: Vec<_> = keys.iter().map(|k| load_key(k)).collect::<Result<_>>()?;
            let refs: Vec<&yanta_core::security::KeyPair> = kps.iter().collect();
            let trust = if require_trusted {
                Some(open(&g, &ui)?.trust_for_verification()?)
            } else {
                None
            };
            let r = yanta_core::repository::build_index(
                &dir,
                &name,
                ttl_days,
                &refs,
                trust.as_ref(),
                vec![],
            )?;
            for w in &r.warnings {
                ui.warn(w);
            }
            emit(&ui, &r, &r.warnings);
            ui.ok(&format!(
                "indexed {} packages into {} (version {}, expires {})",
                r.packages,
                r.index.display(),
                r.version,
                yanta_core::fmt_time(r.expires)
            ));
            Ok(0)
        }
        Command::Repo(RepoCmd::Cosign { dir, key }) => {
            let n = yanta_core::repository::cosign_index(&dir, &load_key(&key)?)?;
            emit(&ui, &serde_json::json!({"signatures": n}), &[]);
            ui.ok(&format!("index now carries {n} signature(s)"));
            Ok(0)
        }
        Command::Repo(RepoCmd::Delegate {
            dir,
            keys,
            publisher,
            scope,
        }) => {
            let kps: Vec<_> = keys.iter().map(|k| load_key(k)).collect::<Result<_>>()?;
            let refs: Vec<&yanta_core::security::KeyPair> = kps.iter().collect();
            let mut pk = yanta_core::security::PublicKey::from_toml(
                &std::fs::read_to_string(&publisher)?,
                &publisher.display().to_string(),
            )?;
            pk.scopes = vec![format!("package:{scope}")];
            let mut d: yanta_core::repository::DelegatedKeys = std::fs::read(dir.join("keys.json"))
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or_default();
            d.keys.retain(|k| k.key_id != pk.key_id);
            d.keys.push(pk.clone());
            d.version += 1;
            yanta_core::repository::write_delegations(&dir, &d, &refs)?;
            emit(&ui, &d, &[]);
            ui.ok(&format!(
                "delegated package:{scope} to {} ({}), keys.json v{}",
                pk.name, pk.key_id, d.version
            ));
            Ok(0)
        }
        Command::Key(KeyCmd::Generate { name, dir, trust }) => {
            if trust {
                let mut y = open(&g, &ui)?;
                let (k, p, id) = y.key_generate(&name, dir, true)?;
                emit(
                    &ui,
                    &serde_json::json!({"key": k, "public": p, "key_id": id}),
                    &[],
                );
                ui.ok(&format!(
                    "generated {id}: {} (public {}) and trusted it",
                    k.display(),
                    p.display()
                ));
            } else {
                let dir = dir.unwrap_or_else(Yanta::keys_dir_user);
                if dir.join(format!("{name}.key")).exists() {
                    return Err(Error::User(format!(
                        "key {name} already exists in {}",
                        dir.display()
                    )));
                }
                let kp = yanta_core::security::KeyPair::generate(&name)?;
                let (k, p) = kp.save(&dir)?;
                emit(
                    &ui,
                    &serde_json::json!({"key": k, "public": p, "key_id": kp.key_id()}),
                    &[],
                );
                ui.ok(&format!(
                    "generated {}: {} (public {})",
                    kp.key_id(),
                    k.display(),
                    p.display()
                ));
                ui.note("keep the .key file secret; share the .pub file");
            }
            Ok(0)
        }
        Command::Env { project } => {
            let layout = match &project {
                Some(p) => Yanta::env_layout(&p.canonicalize()?),
                None => choose_layout(g.root.clone(), g.user, g.system),
            };
            let bin = layout.profile().join("bin");
            let lib = layout.profile().join("lib");
            let share = layout.profile().join("share");
            if ui.json {
                emit(
                    &ui,
                    &serde_json::json!({"PATH": bin, "LD_LIBRARY_PATH": lib, "XDG_DATA_DIRS": share}),
                    &[],
                );
            } else {
                println!("export PATH=\"{}:$PATH\"", bin.display());
                println!(
                    "export XDG_DATA_DIRS=\"{}:${{XDG_DATA_DIRS:-/usr/local/share:/usr/share}}\"",
                    share.display()
                );
                println!("# libraries: packages should use RPATH ($ORIGIN/../lib); if needed:");
                println!(
                    "# export LD_LIBRARY_PATH=\"{}${{LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}}\"",
                    lib.display()
                );
            }
            Ok(0)
        }
        command => run_with_context(command, g, ui),
    }
}

fn load_key(spec: &str) -> Result<yanta_core::security::KeyPair> {
    let path = if spec.ends_with(".key") || spec.contains('/') {
        PathBuf::from(spec)
    } else {
        Yanta::keys_dir_user().join(format!("{spec}.key"))
    };
    if !path.exists() {
        return Err(Error::User(format!(
            "signing key {} not found",
            path.display()
        )));
    }
    Ok(yanta_core::security::KeyPair::load(&path)?)
}

fn run_with_context(command: Command, g: Global, ui: Ui) -> Result<i32> {
    let mut y = open(&g, &ui)?;
    let r = dispatch(&mut y, command, &g, &ui);
    flush_warnings(&mut y, &ui);
    r
}

fn dispatch(y: &mut Yanta, command: Command, g: &Global, ui: &Ui) -> Result<i32> {
    match command {
        Command::Install {
            packages,
            backend,
            with_optional,
            with_system_deps,
            reinstall,
        } => {
            let opts = InstallOpts {
                backend: backend.backend,
                with_optional,
                with_system_deps,
                reinstall,
            };
            let (plan, verified) = y.plan_install(&packages, &opts)?;
            execute(y, ui, plan, verified)
        }
        Command::Remove {
            packages,
            cascade,
            backend,
        } => {
            let plan = y.plan_remove(&packages, false, cascade, backend.backend.as_deref())?;
            execute(y, ui, plan, vec![])
        }
        Command::Purge {
            packages,
            cascade,
            backend,
        } => {
            let plan = y.plan_remove(&packages, true, cascade, backend.backend.as_deref())?;
            execute(y, ui, plan, vec![])
        }
        Command::Update { backend } => {
            let choice = BackendChoice::parse(backend.backend.as_deref())?;
            let mut ok = true;
            let mut results = vec![];
            if choice != BackendChoice::Native {
                results = y.repo_sync(&[])?;
                if !ui.json {
                    ok = print_sync_results(ui, &results);
                }
            }
            let mut native_done = None;
            let native_ok = choice == BackendChoice::Native
                || (choice == BackendChoice::Auto
                    && y.layout.scope == yanta_core::store::Scope::System);
            if native_ok && !g.offline {
                if let Some(nb) = y.native() {
                    let cmds = nb.update_cmds()?;
                    if cmds.is_empty() {
                        ui.note(&format!("{}: metadata is refreshed during `yan upgrade` (avoids partial upgrades)", nb.name()));
                    } else if g.dry_run {
                        for c in &cmds {
                            ui.line(&format!("  $ {}", c.display()));
                        }
                    } else {
                        ui.step(&format!("refreshing {} metadata", nb.name()));
                        nb.run(&cmds, y.elevation().as_deref())?;
                        native_done = Some(nb.name());
                    }
                }
            }
            let res: Vec<serde_json::Value> = results
                .iter()
                .map(|r| match r {
                    Ok(s) => serde_json::to_value(s).unwrap(),
                    Err(e) => serde_json::json!({"error": e}),
                })
                .collect();
            emit(
                ui,
                &serde_json::json!({"repositories": res, "native": native_done}),
                &[],
            );
            Ok(if ok { 0 } else { 1 })
        }
        Command::Upgrade {
            packages,
            security,
            backend,
        } => {
            let plan = y.plan_upgrade(&packages, security, backend.backend.as_deref())?;
            execute(y, ui, plan, vec![])
        }
        Command::Search {
            query,
            backend,
            limit,
            select,
        } => {
            let choice = BackendChoice::parse(backend.backend.as_deref())?;
            let mut hits = y.search(&query, choice != BackendChoice::Yanta)?;
            if choice == BackendChoice::Native {
                hits.retain(|h| h.backend != "yanta");
            }
            hits.truncate(limit);
            emit(ui, &hits, &y.warnings);
            if !ui.json {
                if hits.is_empty() {
                    ui.line("No packages found.");
                    return Ok(1);
                }
                let rows: Vec<Vec<String>> = hits
                    .iter()
                    .enumerate()
                    .map(|(i, h)| {
                        let compat = if h.compatible {
                            String::new()
                        } else {
                            ui.red(&format!(
                                " [{}]",
                                h.incompatibility.clone().unwrap_or_default()
                            ))
                        };
                        vec![
                            format!("{}", i + 1),
                            if h.installed {
                                ui.green(&format!("{} ✓", h.name))
                            } else {
                                ui.bold(&h.name)
                            },
                            if h.version.is_empty() {
                                "-".into()
                            } else {
                                h.version.clone()
                            },
                            h.arch.clone(),
                            if h.repo == h.backend {
                                h.backend.clone()
                            } else {
                                format!("{}/{}", h.backend, h.repo)
                            },
                            if h.download_size > 0 {
                                human_bytes(h.download_size)
                            } else {
                                "-".into()
                            },
                            if h.installed_size > 0 {
                                human_bytes(h.installed_size)
                            } else {
                                "-".into()
                            },
                            h.license.clone(),
                            format!("{}{compat}", h.description),
                        ]
                    })
                    .collect();
                ui.table(
                    &[
                        "#",
                        "NAME",
                        "VERSION",
                        "ARCH",
                        "SOURCE",
                        "DOWNLOAD",
                        "INSTALLED",
                        "LICENSE",
                        "DESCRIPTION",
                    ],
                    &rows,
                );
                if select && ui.interactive {
                    let picked = ui::read_line(
                        "\nInstall which? (numbers separated by spaces, empty to cancel): ",
                    );
                    let names: Vec<String> = picked
                        .split_whitespace()
                        .filter_map(|n| n.parse::<usize>().ok())
                        .filter_map(|i| hits.get(i.wrapping_sub(1)))
                        .map(|h| {
                            if h.backend == "yanta" {
                                format!("{}/{}", h.repo, h.name)
                            } else {
                                h.name.clone()
                            }
                        })
                        .collect();
                    if names.is_empty() {
                        return Ok(0);
                    }
                    let backend = if hits
                        .iter()
                        .any(|h| h.backend != "yanta" && names.contains(&h.name))
                    {
                        Some("native".to_string())
                    } else {
                        None
                    };
                    let (plan, v) = y.plan_install(
                        &names,
                        &InstallOpts {
                            backend,
                            ..Default::default()
                        },
                    )?;
                    return execute(y, ui, plan, v);
                }
            }
            Ok(0)
        }
        Command::Info { package, files } => {
            let info = y.info(&package, true)?;
            let file_list = if files {
                y.db.files_of(&package)?
            } else {
                vec![]
            };
            if ui.json {
                emit(
                    ui,
                    &serde_json::json!({"info": info, "files": file_list}),
                    &y.warnings,
                );
                return Ok(0);
            }
            if let Some(n) = &info.native {
                if info.installed.is_none() && info.available.is_empty() {
                    ui.line(n.trim_end());
                    return Ok(0);
                }
            }
            ui.line(&ui.bold(&info.name));
            if !info.description.is_empty() {
                ui.line(&format!("  {}", info.description));
            }
            let kv = |k: &str, v: String| ui.line(&format!("  {:<14}{v}", format!("{k}:")));
            if let Some(p) = &info.installed {
                kv(
                    "installed",
                    format!(
                        "{} ({}, from {}, {})",
                        p.version,
                        p.arch,
                        p.repo,
                        if p.explicit { "explicit" } else { "dependency" }
                    ),
                );
                kv(
                    "signed by",
                    p.signer.clone().unwrap_or_else(|| "not verified".into()),
                );
                kv("store path", p.store_path.clone());
                kv("files", info.files.to_string());
            }
            if let Some(l) = &info.license {
                kv("license", l.clone());
            }
            if let Some(h) = &info.homepage {
                kv("homepage", h.clone());
            }
            if let Some(p) = &info.pinned {
                kv("pinned", p.clone());
            }
            if info.held {
                kv("held", "yes".into());
            }
            let join = |m: &std::collections::BTreeMap<String, String>| {
                m.iter()
                    .map(|(k, v)| {
                        if v == "*" {
                            k.clone()
                        } else {
                            format!("{k} {v}")
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            if !info.dependencies.is_empty() {
                kv("depends", join(&info.dependencies));
            }
            if !info.optional_dependencies.is_empty() {
                kv("optional", join(&info.optional_dependencies));
            }
            if !info.provides.is_empty() {
                kv("provides", info.provides.join(", "));
            }
            if !info.conflicts.is_empty() {
                kv("conflicts", join(&info.conflicts));
            }
            if !info.required_by.is_empty() {
                kv("required by", info.required_by.join(", "));
            }
            for a in &info.available {
                kv(
                    "available",
                    format!(
                        "{} ({}) in {} — {}{}",
                        a.version,
                        a.arch,
                        a.repo,
                        human_bytes(a.size),
                        a.deprecated
                            .as_ref()
                            .map(|d| format!(" [deprecated: {d}]"))
                            .unwrap_or_default()
                    ),
                );
            }
            for a in &info.advisories {
                kv(
                    "advisory",
                    format!(
                        "{} {} affects {} — {}",
                        a.id, a.severity, a.affected, a.summary
                    ),
                );
            }
            for f in file_list {
                ui.line(&format!("    {}", f.path));
            }
            Ok(0)
        }
        Command::List {
            installed: _,
            available,
            outdated,
            explicit,
            orphans,
            native,
        } => {
            let kind = if available {
                ListKind::Available
            } else if outdated {
                ListKind::Outdated
            } else if explicit {
                ListKind::Explicit
            } else if orphans {
                ListKind::Orphans
            } else {
                ListKind::Installed
            };
            let list = y.list(kind, native)?;
            emit(ui, &list, &y.warnings);
            let rows: Vec<Vec<String>> = list
                .iter()
                .map(|e| {
                    vec![
                        e.name.clone(),
                        e.version.clone(),
                        e.latest.clone().unwrap_or_default(),
                        format!("{}/{}", e.backend, e.repo),
                        if e.explicit {
                            "explicit".into()
                        } else {
                            "dependency".into()
                        },
                    ]
                })
                .collect();
            if rows.is_empty() {
                ui.line("No packages.");
            } else if outdated {
                ui.table(&["NAME", "INSTALLED", "LATEST", "SOURCE", "REASON"], &rows);
            } else {
                let rows: Vec<Vec<String>> = rows
                    .into_iter()
                    .map(|mut r| {
                        r.remove(2);
                        r
                    })
                    .collect();
                ui.table(&["NAME", "VERSION", "SOURCE", "REASON"], &rows);
            }
            Ok(0)
        }
        Command::Autoremove { backend } => {
            let plan = y.plan_autoremove(backend.backend.as_deref())?;
            execute(y, ui, plan, vec![])
        }
        Command::Clean { all } => {
            if g.dry_run {
                ui.note("dry run: `yan clean` would prune caches, old generations and unreferenced store entries");
                return Ok(0);
            }
            let r = y.clean(all)?;
            emit(ui, &r, &[]);
            let store = r.store.clone().unwrap_or_default();
            ui.ok(&format!(
                "removed {} cached file(s) ({}), {} generation(s), {} store entr{} and {} object(s); freed {}",
                r.cache_files_removed,
                human_bytes(r.cache_bytes_freed),
                r.generations_removed.len(),
                store.entries_removed.len(),
                if store.entries_removed.len() == 1 { "y" } else { "ies" },
                store.objects_removed,
                human_bytes(r.cache_bytes_freed + store.bytes_freed)
            ));
            Ok(0)
        }
        Command::Doctor => {
            let checks = y.doctor()?;
            emit(ui, &checks, &y.warnings);
            let mut failed = false;
            for c in &checks {
                let mark = match c.status.as_str() {
                    "ok" => ui.green(if ui.color { "✓" } else { "[ok]  " }),
                    "warn" => ui.yellow(if ui.color { "!" } else { "[warn]" }),
                    _ => {
                        failed = true;
                        ui.red(if ui.color { "✗" } else { "[fail]" })
                    }
                };
                ui.line(&format!("{mark} {:<18} {}", c.check, c.detail));
            }
            Ok(if failed { 1 } else { 0 })
        }
        Command::Repair => {
            let r = y.repair()?;
            emit(ui, &r, &[]);
            for a in &r.actions {
                ui.ok(a);
            }
            for p in &r.problems_remaining {
                ui.warn(p);
            }
            Ok(if r.problems_remaining.is_empty() {
                0
            } else {
                1
            })
        }
        Command::Verify { targets } => {
            let mut results = Vec::new();
            let (files, names): (Vec<String>, Vec<String>) = targets
                .into_iter()
                .partition(|t| t.ends_with(".yanpkg") || Path::new(t).is_file());
            for f in &files {
                results.push(y.verify_file(Path::new(f))?);
            }
            if !names.is_empty() || files.is_empty() {
                results.extend(y.verify_installed(&names)?);
            }
            emit(ui, &results, &y.warnings);
            let mut bad = 0;
            for r in &results {
                if r.ok {
                    let sig = match &r.signature {
                        Some(yanta_core::security::SignatureStatus::Valid { key_id, signer }) => {
                            format!(" — signed by {signer} ({key_id})")
                        }
                        _ => String::new(),
                    };
                    ui.ok(&format!("{}{sig}", r.target));
                } else {
                    bad += 1;
                    let sig = match &r.signature {
                        Some(yanta_core::security::SignatureStatus::Unsigned) => {
                            " (unsigned)".to_string()
                        }
                        Some(yanta_core::security::SignatureStatus::Untrusted {
                            key_id,
                            reason,
                        }) => format!(" (signature by {key_id}: {reason})"),
                        Some(yanta_core::security::SignatureStatus::Invalid { reason }) => {
                            format!(" (invalid signature: {reason})")
                        }
                        _ => String::new(),
                    };
                    ui.line(&format!("{} {}{sig}", ui.red("✗"), r.target));
                    for p in r.problems.iter().take(20) {
                        ui.line(&format!("    {p}"));
                    }
                }
            }
            if results.is_empty() {
                ui.line("Nothing to verify.");
            }
            Ok(if bad > 0 { 1 } else { 0 })
        }
        Command::History { id, limit } => {
            let list = match id {
                Some(i) => vec![y
                    .db
                    .transaction(i)?
                    .ok_or_else(|| Error::User(format!("transaction {i} not found")))?],
                None => y.history(limit)?,
            };
            emit(ui, &list, &[]);
            let rows: Vec<Vec<String>> = list
                .iter()
                .map(|t| {
                    let changes = match &t.changes {
                        serde_json::Value::Array(a) => a
                            .iter()
                            .map(|c| {
                                format!(
                                    "{} {}",
                                    c["action"].as_str().unwrap_or(""),
                                    c["name"].as_str().unwrap_or("")
                                )
                            })
                            .collect::<Vec<_>>()
                            .join(", "),
                        serde_json::Value::Object(o) => o
                            .get("packages")
                            .map(|p| p.to_string())
                            .or_else(|| o.get("error").map(|e| e.to_string()))
                            .unwrap_or_default(),
                        _ => String::new(),
                    };
                    let status = match t.status.as_str() {
                        "committed" => ui.green("committed"),
                        "failed" | "interrupted" => ui.red(&t.status),
                        s => ui.yellow(s),
                    };
                    vec![
                        format!("#{:04}", t.id),
                        yanta_core::fmt_time(t.started),
                        t.kind.clone(),
                        t.backend.clone(),
                        status,
                        changes,
                    ]
                })
                .collect();
            if rows.is_empty() {
                ui.line("No transactions yet.");
            }
            ui.table(
                &["ID", "DATE", "KIND", "BACKEND", "STATUS", "CHANGES"],
                &rows,
            );
            Ok(0)
        }
        Command::Rollback {
            transaction,
            generation,
            list,
        } => {
            if list {
                let (current, gens) = y.generations()?;
                emit(
                    ui,
                    &serde_json::json!({"current": current, "generations": gens}),
                    &[],
                );
                let rows: Vec<Vec<String>> = gens
                    .iter()
                    .map(|gr| {
                        vec![
                            if gr.id == current {
                                ui.green(&format!("{} *", gr.id))
                            } else {
                                gr.id.to_string()
                            },
                            yanta_core::fmt_time(gr.created),
                            gr.txid.map(|t| format!("#{t:04}")).unwrap_or_default(),
                            gr.packages
                                .iter()
                                .map(|p| format!("{} {}", p.name, p.version))
                                .collect::<Vec<_>>()
                                .join(", "),
                        ]
                    })
                    .collect();
                ui.table(&["GEN", "CREATED", "TX", "PACKAGES"], &rows);
                return Ok(0);
            }
            if g.dry_run {
                ui.note("dry run: no changes were made");
                return Ok(0);
            }
            if !y.opts.assume_yes {
                if !ui.interactive {
                    return Err(Error::User(
                        "refusing to roll back non-interactively without --yes".into(),
                    ));
                }
                let what = match (transaction, generation) {
                    (Some(t), _) => format!("Undo transaction #{t:04}?"),
                    (_, Some(gen)) => format!("Switch to generation {gen}?"),
                    _ => "Roll back to the previous generation?".into(),
                };
                if !(TermPrompter { ui: *ui }).confirm(&what, true) {
                    return Ok(1);
                }
            }
            let r = y.rollback(transaction, generation)?;
            emit(ui, &r, &r.warnings);
            for c in &r.changes {
                ui.step(&serde_json::to_string(c).unwrap_or_default());
            }
            for w in &r.warnings {
                ui.note(w);
            }
            ui.ok(&format!(
                "Rolled back: generation {} → {}. Transaction #{:04} committed.",
                r.gen_from, r.gen_to, r.id
            ));
            Ok(0)
        }
        Command::Pin {
            package,
            constraint,
        } => {
            let spec = y.pin(&package, constraint.as_deref())?;
            emit(
                ui,
                &serde_json::json!({"package": package, "constraint": spec}),
                &[],
            );
            ui.ok(&format!("pinned {package} to {spec}"));
            Ok(0)
        }
        Command::Unpin { package } => {
            let had = y.unpin(&package)?;
            emit(
                ui,
                &serde_json::json!({"package": package, "removed": had}),
                &[],
            );
            if had {
                ui.ok(&format!("unpinned {package}"));
                Ok(0)
            } else {
                Err(Error::User(format!("{package} is not pinned")))
            }
        }
        Command::Hold { package } | Command::Unhold { package } if g.dry_run => {
            ui.note(&format!("dry run: would change the hold on {package}"));
            Ok(0)
        }
        Command::Hold { package } => {
            let b = y.hold(&package, true)?;
            emit(
                ui,
                &serde_json::json!({"package": package, "backend": b}),
                &[],
            );
            ui.ok(&format!("held {package} ({b})"));
            Ok(0)
        }
        Command::Unhold { package } => {
            let b = y.hold(&package, false)?;
            emit(
                ui,
                &serde_json::json!({"package": package, "backend": b}),
                &[],
            );
            ui.ok(&format!("released {package} ({b})"));
            Ok(0)
        }
        Command::Download {
            packages,
            dest,
            with_deps,
            backend,
        } => {
            let files = y.download(&packages, &dest, with_deps, backend.backend.as_deref())?;
            emit(ui, &files, &[]);
            for f in files {
                ui.ok(&format!("{}", f.display()));
            }
            Ok(0)
        }
        Command::Depends { package, recursive } => {
            let d = y.depends(&package, recursive)?;
            emit(ui, &d, &y.warnings);
            if d.is_empty() {
                ui.line(&format!("{package} has no dependencies."));
            }
            for (k, v) in d {
                ui.line(&format!("{k} {}", if v == "*" { String::new() } else { v }));
            }
            Ok(0)
        }
        Command::Graph { package, output } => {
            let dot = y.graph(&package)?;
            match output {
                Some(p) => {
                    std::fs::write(&p, &dot)?;
                    ui.ok(&format!(
                        "wrote {} (render with: dot -Tsvg {} -o graph.svg)",
                        p.display(),
                        p.display()
                    ));
                }
                None if ui.json => emit(ui, &serde_json::json!({"dot": dot}), &[]),
                None => print!("{dot}"),
            }
            Ok(0)
        }
        Command::Why { package } => {
            let paths = y.why(&package)?;
            emit(ui, &paths, &[]);
            for p in paths {
                ui.line(&p.join(" → "));
            }
            Ok(0)
        }
        Command::Audit { fail_on } => {
            let r = y.audit()?;
            emit(ui, &r, &y.warnings);
            if !ui.json {
                if r.findings.is_empty() {
                    ui.ok(&format!("no known vulnerabilities in {} installed package(s) ({} advisories checked)", r.scanned, r.advisories));
                } else {
                    let rows: Vec<Vec<String>> = r
                        .findings
                        .iter()
                        .map(|f| {
                            let sev = f.advisory.severity.to_string();
                            let sev = if f.advisory.severity >= yanta_core::audit::Severity::High {
                                ui.red(&sev)
                            } else {
                                ui.yellow(&sev)
                            };
                            vec![
                                f.package.clone(),
                                f.version.clone(),
                                f.advisory.id.clone(),
                                sev,
                                f.available_fix.clone().unwrap_or_else(|| "none".into()),
                                f.advisory.summary.clone(),
                            ]
                        })
                        .collect();
                    ui.table(
                        &[
                            "PACKAGE", "VERSION", "ADVISORY", "SEVERITY", "FIX", "SUMMARY",
                        ],
                        &rows,
                    );
                    ui.note("apply fixes with `yan upgrade --security`");
                }
                match (&r.audit_log_records, &r.audit_log_error) {
                    (Some(n), _) => ui.ok(&format!("supply-chain audit log intact ({n} records)")),
                    (_, Some(e)) => ui.warn(&format!("audit log: {e}")),
                    _ => {}
                }
            }
            if let Some(level) = fail_on {
                let mut c = yanta_core::Config::default();
                c.security.block_vulnerable = level;
                if let Some(t) = c.severity_threshold() {
                    if r.findings.iter().any(|f| f.advisory.severity >= t) {
                        return Ok(6);
                    }
                }
            }
            Ok(0)
        }
        Command::Benchmark {
            runs,
            compare_native,
        } => {
            let m = y.benchmark(runs, compare_native)?;
            emit(ui, &m, &[]);
            let rows: Vec<Vec<String>> = m
                .iter()
                .map(|x| {
                    vec![
                        x.tool.clone(),
                        x.name.clone(),
                        x.runs.to_string(),
                        format!("{:.2}", x.median_ms),
                        format!("{:.2}", x.min_ms),
                        x.detail.clone(),
                    ]
                })
                .collect();
            ui.table(
                &[
                    "TOOL",
                    "MEASUREMENT",
                    "RUNS",
                    "MEDIAN ms",
                    "MIN ms",
                    "DETAIL",
                ],
                &rows,
            );
            ui.note("measured on this machine just now; results depend on caches, repositories and hardware");
            Ok(0)
        }
        Command::Repo(rc) => repo_cmd(y, rc, g, ui),
        Command::Publish {
            package,
            to,
            token,
            repo_key,
            repo_name,
        } => {
            let key = repo_key.map(|k| load_key(&k)).transpose()?;
            let r = y.publish(
                &package,
                &to,
                token.as_deref(),
                key.as_ref(),
                repo_name.as_deref(),
            )?;
            emit(ui, &r, &[]);
            ui.ok(&format!(
                "published {} {} to {} — {}",
                r.package,
                r.version,
                r.target,
                r.response.trim()
            ));
            Ok(0)
        }
        Command::Lock { project } => {
            let l = y.lock(&project)?;
            emit(ui, &l, &y.warnings);
            ui.ok(&format!(
                "locked {} package(s) into {}",
                l.packages.len(),
                project.join("yanta.lock").display()
            ));
            for p in &l.packages {
                ui.info(&format!(
                    "  {} {} ({}) sha256:{}",
                    p.name,
                    p.version,
                    p.repo,
                    &p.sha256[..16]
                ));
            }
            Ok(0)
        }
        Command::Sync { project } => {
            let project = project.canonicalize()?;
            let r = y.sync_env(&project, &TermPrompter { ui: *ui })?;
            emit(ui, &r, &r.warnings);
            if r.changes.is_empty() {
                ui.ok("environment already matches yanta.lock");
            } else {
                for c in &r.changes {
                    ui.step(&serde_json::to_string(c).unwrap_or_default());
                }
                ui.ok(&format!(
                    "environment synced (generation {} → {})",
                    r.gen_from, r.gen_to
                ));
            }
            ui.note(&format!(
                "activate with: eval \"$(yan env --project {})\"",
                project.display()
            ));
            Ok(0)
        }
        Command::Export {
            output,
            native,
            sbom,
        } => {
            let text = if sbom {
                let comps: Vec<(String, String, Option<String>)> =
                    y.db.installed()?
                        .into_iter()
                        .map(|p| {
                            let lic = yanta_core::format::Manifest::from_toml(&p.manifest)
                                .ok()
                                .and_then(|m| m.package.license);
                            (p.name, p.version, lic)
                        })
                        .collect();
                serde_json::to_string_pretty(&yanta_core::builder::cyclonedx(&comps)).unwrap()
            } else {
                let ex = y.export(native)?;
                toml::to_string_pretty(&ex).map_err(|e| Error::Msg(e.to_string()))?
            };
            match output {
                Some(p) => {
                    std::fs::write(&p, &text)?;
                    ui.ok(&format!("wrote {}", p.display()));
                }
                None => print!("{text}"),
            }
            Ok(0)
        }
        Command::Import {
            file,
            trust_keys,
            native,
        } => {
            let (specs, native_list) = y.import(&file, trust_keys)?;
            ui.ok(&format!(
                "imported repositories, pins and holds from {}",
                file.display()
            ));
            if !specs.is_empty() && !y.opts.offline {
                let _ = y.repo_sync(&[])?;
            }
            let mut code = 0;
            if !specs.is_empty() {
                let (plan, v) = y.plan_install(
                    &specs,
                    &InstallOpts {
                        backend: Some("yanta".into()),
                        ..Default::default()
                    },
                )?;
                code = execute(y, ui, plan, v)?;
            }
            if native && !native_list.is_empty() {
                let (plan, v) = y.plan_install(
                    &native_list,
                    &InstallOpts {
                        backend: Some("native".into()),
                        ..Default::default()
                    },
                )?;
                code = code.max(execute(y, ui, plan, v)?);
            }
            Ok(code)
        }
        Command::SelfUpdate { check, url } => {
            let r = y.self_update(check || g.dry_run, url.as_deref())?;
            emit(ui, &r, &[]);
            if r.updated {
                ui.ok(&format!(
                    "updated yan {} → {} (signed by {})",
                    r.current,
                    r.latest,
                    r.signed_by.join(", ")
                ));
            } else if r.latest != r.current {
                ui.line(&format!(
                    "yan {} is available (current {}); run `yan self-update`",
                    r.latest, r.current
                ));
            } else {
                ui.ok(&format!("yan {} is up to date", r.current));
            }
            Ok(0)
        }
        Command::Key(kc) => match kc {
            KeyCmd::List => {
                let keys = y.key_list();
                emit(ui, &keys, &[]);
                let now = yanta_core::security::now();
                let rows: Vec<Vec<String>> = keys
                    .iter()
                    .map(|k| {
                        let status = if k.revoked {
                            ui.red("revoked")
                        } else if k.expires.map(|e| e <= now).unwrap_or(false) {
                            ui.yellow("expired")
                        } else {
                            ui.green("trusted")
                        };
                        vec![
                            k.key_id.clone(),
                            k.name.clone(),
                            status,
                            k.scopes.join(" "),
                            k.expires
                                .map(yanta_core::fmt_time)
                                .unwrap_or_else(|| "never".into()),
                        ]
                    })
                    .collect();
                if rows.is_empty() {
                    ui.line("No trusted keys.");
                }
                ui.table(&["KEY ID", "NAME", "STATUS", "SCOPES", "EXPIRES"], &rows);
                Ok(0)
            }
            KeyCmd::Trust {
                file,
                scopes,
                expires_days,
            } => {
                let k = y.key_trust(&file, scopes, expires_days)?;
                emit(ui, &k, &[]);
                ui.ok(&format!(
                    "trusting {} ({}) for {}",
                    k.key_id,
                    k.name,
                    k.scopes.join(", ")
                ));
                Ok(0)
            }
            KeyCmd::Revoke { key_id } => {
                y.key_revoke(&key_id)?;
                emit(ui, &serde_json::json!({"revoked": key_id}), &[]);
                ui.ok(&format!("revoked {key_id}"));
                Ok(0)
            }
            KeyCmd::Generate { .. } => unreachable!(),
        },
        Command::Config(cc) => match cc {
            ConfigCmd::Path => {
                emit(ui, &y.layout.config_file(), &[]);
                ui.line(&y.layout.config_file().display().to_string());
                Ok(0)
            }
            ConfigCmd::Show => {
                if ui.json {
                    emit(ui, &y.config, &[]);
                } else {
                    print!("{}", y.config.to_toml());
                }
                Ok(0)
            }
            ConfigCmd::Get { key } => {
                let v = y
                    .config
                    .get(&key)
                    .ok_or_else(|| Error::User(format!("unknown key {key}")))?;
                emit(ui, &v, &[]);
                ui.line(&v);
                Ok(0)
            }
            ConfigCmd::Set { key, value } => {
                let mut c = y.config.clone();
                c.set(&key, &value).map_err(Error::User)?;
                std::fs::create_dir_all(&y.layout.config)?;
                yanta_core::repository::atomic_write(
                    &y.layout.config_file(),
                    c.to_toml().as_bytes(),
                )?;
                emit(ui, &serde_json::json!({key.clone(): value}), &[]);
                ui.ok(&format!("{key} = {}", c.get(&key).unwrap_or_default()));
                Ok(0)
            }
        },
        _ => unreachable!("handled before opening the context"),
    }
}

fn repo_cmd(y: &mut Yanta, rc: RepoCmd, g: &Global, ui: &Ui) -> Result<i32> {
    match rc {
        RepoCmd::Add {
            name,
            url,
            key,
            key_ids,
            priority,
            mirrors,
            namespaces,
            threshold,
            package_scope,
            no_sync,
            token_env,
        } => {
            if key.is_none() && key_ids.is_empty() {
                ui.warn("no --key given: metadata will only verify if a key with scope repo:<name> is already trusted");
            }
            let (path, sync) = y.repo_add(
                &name,
                &url,
                RepoAddOpts {
                    priority,
                    key_file: key,
                    key_ids,
                    threshold,
                    namespaces,
                    mirrors,
                    package_scope,
                    no_sync: no_sync || g.dry_run,
                    token_env,
                },
            )?;
            emit(
                ui,
                &serde_json::json!({"config": path, "sync": sync}),
                &y.warnings,
            );
            ui.ok(&format!("added repository {name} ({})", path.display()));
            if let Some(s) = sync {
                print_sync_results(ui, &[Ok(s)]);
            }
            Ok(0)
        }
        RepoCmd::Remove { name } => {
            y.repo_remove(&name)?;
            emit(ui, &serde_json::json!({"removed": name}), &[]);
            ui.ok(&format!("removed repository {name}"));
            Ok(0)
        }
        RepoCmd::List => {
            let list = y.repo_list()?;
            emit(ui, &list, &y.warnings);
            let rows: Vec<Vec<String>> = list
                .iter()
                .map(|r| {
                    let st = match (&r.state, r.expired) {
                        (None, _) => ui.yellow("not synced"),
                        (Some(_), true) => ui.red("expired"),
                        (Some(s), false) => format!(
                            "v{} · {} pkgs · {}",
                            s.index_version,
                            r.packages.unwrap_or(0),
                            yanta_core::fmt_time(s.synced)
                        ),
                    };
                    vec![
                        r.config.name.clone(),
                        r.config.priority.to_string(),
                        if r.config.enabled {
                            "yes".into()
                        } else {
                            "no".into()
                        },
                        r.config.url.clone(),
                        st,
                        if r.config.namespaces.is_empty() {
                            String::new()
                        } else {
                            r.config.namespaces.join(",")
                        },
                    ]
                })
                .collect();
            if rows.is_empty() {
                ui.line("No repositories configured. Add one with: yan repo add <name> <url> --key <repo.pub>");
            }
            ui.table(
                &["NAME", "PRIORITY", "ENABLED", "URL", "STATUS", "NAMESPACES"],
                &rows,
            );
            Ok(0)
        }
        RepoCmd::Sync { names } => {
            let r = y.repo_sync(&names)?;
            let res: Vec<serde_json::Value> = r
                .iter()
                .map(|x| match x {
                    Ok(s) => serde_json::to_value(s).unwrap(),
                    Err(e) => serde_json::json!({"error": e}),
                })
                .collect();
            emit(ui, &res, &[]);
            let ok = if ui.json {
                r.iter().all(|x| x.is_ok())
            } else {
                print_sync_results(ui, &r)
            };
            Ok(if ok { 0 } else { 1 })
        }
        RepoCmd::Mirror { name, dest } => match (name, dest) {
            (Some(n), Some(d)) => {
                let count = y.repo_mirror(&n, &d)?;
                emit(
                    ui,
                    &serde_json::json!({"repository": n, "dest": d, "packages": count}),
                    &[],
                );
                ui.ok(&format!("mirrored {n} ({count} packages) into {} — serve it or add it with `yan repo add {n}-mirror file://{}`", d.display(), d.display()));
                Ok(0)
            }
            (_, None) => {
                let m = y.measure_mirrors()?;
                emit(ui, &m, &[]);
                let rows: Vec<Vec<String>> = m
                    .iter()
                    .map(|(r, u, l)| {
                        vec![
                            r.clone(),
                            u.clone(),
                            l.map(|v| format!("{v} ms"))
                                .unwrap_or_else(|| ui.red("unreachable")),
                        ]
                    })
                    .collect();
                ui.table(&["REPOSITORY", "MIRROR", "LATENCY"], &rows);
                ui.note("downloads prefer the fastest reachable mirror");
                Ok(0)
            }
            (None, Some(_)) => Err(Error::User("usage: yan repo mirror <name> <dest>".into())),
        },
        RepoCmd::Index { .. } | RepoCmd::Cosign { .. } | RepoCmd::Delegate { .. } => unreachable!(),
    }
}
