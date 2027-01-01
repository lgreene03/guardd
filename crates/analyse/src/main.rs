//! `guard-analyse`: Guard's analyser. It reads the decision log,
//! asks a model on this Mac about the unusual windows of agent and script
//! sessions, and records what it judges suspicious as findings. It blocks
//! nothing and changes nothing that is enforced.
//!
//! ```text
//! guard-analyse once --log LOG [--config PATH] [--findings PATH]
//! guard-analyse watch [--config PATH]
//! guard-analyse eval --ordinary LOG... --hostile LOG... [--digests FILE...] [--labels FILE] [--config PATH]
//! guard-analyse digest --log LOG [--out FILE]
//! ```
//!
//! `once` judges one recorded log, plain or gzip, prints each finding as a
//! JSON line and the counts on standard error, and with `--findings` also
//! writes the findings there. `eval` reports, per log, how many session
//! windows were gated, asked, judged suspicious and failed, which is how
//! false alarms are measured, and with the alerts the detectors raise for
//! every 100 hours of session time, with their bound; `--labels` names a
//! file that marks stretches of a log benign or hostile, and `--digests`
//! adds benign use kept as digests. `digest` writes a log as one line a
//! window, with the numbers every detector reads and no path. `watch` follows the decision log across
//! rotation, from its end at the time it starts, and writes findings to the
//! findings log; it reads its configuration only if root alone can have
//! written it, and writes findings only in Guard's own log folder. With no
//! configuration the backend is `off`: windows are summarised and gated, and
//! no model is asked.
//!
//! `watch` prints its counts on standard error every ten minutes, or as
//! often as the configuration's `report_s` says, and once more when SIGINT
//! or SIGTERM stops it.
//!
//! Exit codes: 0 when the command ran, `watch` stopped by SIGINT or SIGTERM
//! among them, as `guardd` exits after a clean stop; 2 on misuse, an
//! unreadable log, a configuration refused, or, for `watch`, a judge thread
//! that ended.

use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use std::sync::Arc;

use analyse::config::{self, Config};
use analyse::push::{self, Pusher};
use analyse::run::{self, Analyser};
use analyse::{finding, limits, measure};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Background priority before anything else, so even reading a large log
    // yields to the developer's work.
    if let Err(e) = limits::background() {
        model::stderr_line!("guard-analyse: cannot lower its own priority: {e}");
    }
    let result = match args.first().map(String::as_str) {
        Some("once") => once(&args[1..]),
        Some("watch") => watch(&args[1..]),
        Some("eval") => eval(&args[1..]),
        Some("digest") => digest(&args[1..]),
        _ => Err(usage()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            model::stderr_line!("{msg}");
            ExitCode::from(2)
        }
    }
}

fn usage() -> String {
    "usage:\n  guard-analyse once --log LOG [--config PATH] [--findings PATH]\n  guard-analyse watch [--config PATH]\n  guard-analyse eval --ordinary LOG... --hostile LOG... [--digests FILE...] [--labels FILE] [--config PATH]\n  guard-analyse digest --log LOG [--out FILE]".into()
}

/// The developer's own configuration, or backend `off`.
fn own_config(path: Option<&String>) -> Result<Config, String> {
    match path {
        None => Ok(Config::default()),
        Some(p) => config::read_own(Path::new(p)).map_err(|e| format!("configuration {p} refused: {e}")),
    }
}

fn once(args: &[String]) -> Result<(), String> {
    let (mut log, mut config, mut findings) = (None, None, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--log" => log = it.next(),
            "--config" => config = Some(it.next().ok_or_else(usage)?),
            "--findings" => findings = Some(it.next().ok_or_else(usage)?),
            _ => return Err(usage()),
        }
    }
    let log = log.ok_or_else(usage)?;
    let config = own_config(config)?;
    let model = config.model.as_ref().map(|m| m.build());
    let mut analyser = Analyser::new(model.as_deref(), config.limits).with_alerts(config.alerts.clone(), 1);
    let writer = match findings {
        Some(p) => Some(finding::open(Path::new(p)).map_err(|e| format!("findings {p} refused: {e}"))?),
        None => None,
    };
    let tally = run::once(Path::new(log), &mut analyser, writer.as_ref(), &mut io::stdout().lock())?;
    if let Some(w) = writer {
        let stats = w.finish().map_err(|e| e.to_string())?;
        if stats.dropped + stats.failed > 0 {
            model::stderr_line!("guard-analyse: {} findings not written", stats.dropped + stats.failed);
        }
    }
    model::stderr_line!("guard-analyse: model {}: {}", analyser.model_id(), tally.line());
    Ok(())
}

fn watch(args: &[String]) -> Result<(), String> {
    let path = match args {
        [] => PathBuf::from(config::CONFIG),
        [flag, p] if flag == "--config" => PathBuf::from(p),
        _ => return Err(usage()),
    };
    // Before any other thread starts, the findings writer's among them, so
    // that SIGINT and SIGTERM reach only the thread that waits for them,
    // and stop watch with its final counts.
    let (stop, _signals) = run::Stop::on_signals().map_err(|e| format!("cannot wait for SIGINT and SIGTERM: {e}"))?;
    #[cfg(target_os = "macos")]
    sockets::stderr::follow();
    let config = config::read_trusted(&path).map_err(|e| format!("configuration {} refused: {e}", path.display()))?;
    let push = config.push.then(|| Arc::new(Pusher::to_guardd()));
    let tap = push.clone().map(push::tap);
    let findings = finding::open_trusted_with(&config.findings, tap)
        .map_err(|e| format!("findings log {} refused: {e}", config.findings.display()))?;
    let model = config.model.as_ref().map(|m| m.build());
    model::stderr_line!(
        "guard-analyse: watching {} from its end now, so nothing logged before this start is judged; model {}{}; findings to {}; counts every {} s, and once more when stopped by SIGINT or SIGTERM",
        config.decisions.display(),
        model.as_ref().map_or_else(|| "off".to_owned(), |m| m.id()),
        config.model.as_ref().map_or_else(String::new, |m| {
            let who = &m.server.identity;
            match &who.sha256 {
                Some(d) => format!(", only if served by {}'s file with digest {}", who.user, analyse::proc_peer::hex(d)),
                None => format!(", only if served by {}'s code signed by team {} as {}", who.user, who.team_id, who.signing_id),
            }
        }),
        config.findings.display(),
        config.report_every.as_secs()
    );
    run::watch(&config, model, findings, push, &stop)
}

fn eval(args: &[String]) -> Result<(), String> {
    let (mut ordinary, mut hostile, mut digests, mut config, mut labels) = (Vec::new(), Vec::new(), Vec::new(), None, None);
    let mut into: Option<&mut Vec<PathBuf>> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--ordinary" => into = Some(&mut ordinary),
            "--hostile" => into = Some(&mut hostile),
            "--digests" => into = Some(&mut digests),
            "--config" => {
                config = Some(it.next().ok_or_else(usage)?);
                into = None;
            }
            "--labels" => {
                labels = Some(it.next().ok_or_else(usage)?);
                into = None;
            }
            log if !log.starts_with("--") => match into.as_mut() {
                Some(v) => v.push(PathBuf::from(log)),
                None => return Err(usage()),
            },
            _ => return Err(usage()),
        }
    }
    if ordinary.is_empty() && hostile.is_empty() && digests.is_empty() {
        return Err(usage());
    }
    let config = own_config(config)?;
    let labels = match labels {
        Some(p) => measure::read_window_labels(Path::new(p))?,
        None => Vec::new(),
    };
    if !(ordinary.is_empty() && hostile.is_empty()) {
        let model = config.model.as_ref().map(|m| m.build());
        let mut analyser = Analyser::new(model.as_deref(), config.limits).with_alerts(config.alerts.clone(), 1);
        let rows = run::eval(&ordinary, &hostile, &mut analyser)?;
        print!("{}", run::render_eval(&rows, &analyser.model_id()));
    }
    print!("{}", measure::over(&ordinary, &hostile, &digests, &labels)?.render());
    Ok(())
}

fn digest(args: &[String]) -> Result<(), String> {
    let (mut log, mut out) = (None, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--log" => log = it.next(),
            "--out" => out = Some(it.next().ok_or_else(usage)?),
            _ => return Err(usage()),
        }
    }
    let log = log.ok_or_else(usage)?;
    let lines = match out {
        Some(p) => {
            let file = std::fs::OpenOptions::new().write(true).create_new(true).open(p).map_err(|e| format!("{p}: {e}"))?;
            let mut w = std::io::BufWriter::new(file);
            let n = measure::digest_log(Path::new(log), &mut w)?;
            io::Write::flush(&mut w).map_err(|e| e.to_string())?;
            n
        }
        None => measure::digest_log(Path::new(log), &mut io::stdout().lock())?,
    };
    model::stderr_line!("guard-analyse: {lines} windows");
    Ok(())
}
