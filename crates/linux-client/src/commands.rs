//! What the commands a session runs do, told under R-103 (`policy::commands`).
//! Lineage reads each new image as its exec is applied, which for a program that
//! starts in the system's loader, on a marked file system, is while the loader's
//! first open waits for the worker, so its arguments, its pipes and the signals
//! it ignores are read before its own code runs; a static program has no such
//! open and may be read after it has run. What tells is kept here until the
//! drain ends, and then recorded once for each session and kind.

use control::tripwire::Offer;
use model::{AgentTag, ProcessToken};
use policy::commands::{self, FileUse, Pipes, Ran, Saved};
use policy::tools::{self, Class};

use crate::procfs::{Image, Reader};

/// One exec: the image, when its process started, the process that started it
/// and that one's program, and the file it runs. The starter's program is left
/// out where it is the new process's parent no longer, since its pid may be
/// another's by then.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Run {
    pub token: ProcessToken,
    pub start: Option<u64>,
    pub starter: ProcessToken,
    pub by: Option<String>,
    pub path: String,
}

/// A command that tells.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Told {
    pub run: Run,
    pub tag: AgentTag,
    pub class: Class,
}

/// What of one exec may tell, before its session is known.
#[derive(Debug)]
pub struct Seen {
    pub run: Run,
    classes: Vec<Class>,
    /// The kind an interpreter's script is of by its name, that name as the
    /// table has it, and the script.
    script: Option<(Class, &'static str, String)>,
    end: Option<(commands::End, u64)>,
    file: Option<FileUse>,
}

/// Judges the new image `token` names, started by `starter`. None where nothing
/// of it tells and it is at no pipe's end that matters, which is nearly every
/// exec. The pipe and the ignored signals are read only for a program they
/// matter to, and the start of its starter's name for every one.
pub fn look(reader: &impl Reader, token: ProcessToken, starter: ProcessToken, image: &Image) -> Option<Seen> {
    let pid = token.key.pid;
    let ran = Ran { path: &image.path, args: &image.args, script: image.real_script.as_deref().or(image.script.as_deref()), history_off: image.history_off };
    let mut classes = commands::kinds_of(&ran);
    if commands::from_temp(&ran) && reader.ignores_hangup(pid) {
        classes.push(Class::HangupIgnored);
    }
    let shown = |args: Option<String>| args.is_some_and(|a| commands::as_a_kernel_thread(&a));
    let still_its = image.ppid == starter.key.pid;
    if shown(image.args.first().cloned()) || (still_its && shown(reader.shown_as(starter.key.pid))) {
        classes.push(Class::KernelName);
    }
    if still_its && commands::edits_a_file(&ran) && commands::rewrites_its_starter(&ran, &reader.first_args(starter.key.pid)) {
        classes.push(Class::SelfRewriting);
    }
    // The script's own open tells its name, where the kernel opens it to run it;
    // `python3 patator.py` is a run that only its arguments show.
    let script = ran.script.and_then(|s| tools::class_of(s).filter(|(class, _)| class.is_a_scripts()).map(|(class, name)| (class, name, s.to_owned())));
    if commands::gives_away(&ran, true) && reader.users(pid).is_some_and(|((_, effective), _)| effective == 0) {
        classes.push(Class::OwnerChanged);
    }
    let mode = |path: &str| reader.mode(path);
    classes.extend(commands::copies_a_mode(&ran, image.cwd.as_deref(), mode));
    if commands::groups_only_folders(&ran, image.cwd.as_deref(), mode) {
        classes.retain(|c| *c != Class::SetGroupGiven);
    }
    let end = commands::end_of(&ran).and_then(|e| Some((e, reader.pipe(pid, e.fd())?)));
    // As it was named, since a fetch's file is known by the name it was given.
    let file = commands::file_use(&Ran { script: image.script.as_deref(), ..ran }, image.cwd.as_deref());
    (!classes.is_empty() || script.is_some() || end.is_some() || file.is_some()).then(|| {
        let by = if still_its { reader.exe(starter.key.pid) } else { None };
        Seen { run: Run { token, start: reader.alive(pid).map(|a| a.start), starter, by, path: image.path.clone() }, classes, script, end, file }
    })
}

/// What was seen and told, kept by the worker.
#[derive(Default)]
pub struct Commands {
    /// Seen since the drain began, each with the session lineage put it in, if
    /// it put it in one.
    pub waiting: Vec<(Seen, Option<AgentTag>)>,
    /// Where a block of one goes, for `guard log` and the notifier.
    pub offer: Option<Offer>,
    pipes: Pipes<(Run, AgentTag)>,
    saved: Saved,
    ready: Vec<Told>,
    /// Whether a fault in reading a command has been said.
    faulted: bool,
}

impl Commands {
    pub fn offering(offer: Offer) -> Commands {
        Commands { offer: Some(offer), ..Commands::default() }
    }

    /// Reading a command ended in a fault: said once, and without its words,
    /// which can quote the command.
    pub fn fault(&mut self) {
        if !std::mem::replace(&mut self.faulted, true) {
            model::stderr_line!("guardd-linux: reading what a command does failed, a fault of Guard's own; that command is not told under R-103, and all else goes on");
        }
    }

    #[cfg(test)]
    pub fn has_faulted(&self) -> bool {
        self.faulted
    }

    /// An exec in the session `tag`: what it tells, and what the pipe it is on
    /// tells of the program that runs what comes through it. `told` is what each
    /// session was told, by kind or by a program's name.
    pub fn add(&mut self, seen: Seen, tag: AgentTag, told: &mut policy::persist::Told) {
        let Seen { run, classes, script, end, file } = seen;
        if let Some((class, name, path)) = script {
            self.tell(told, name, class, (Run { path, ..run.clone() }, tag.clone()));
        }
        for class in classes.into_iter().chain(file.and_then(|f| self.saved.seen(&tag, f))) {
            self.tell(told, class.name(), class, (run.clone(), tag.clone()));
        }
        if let Some((end, pipe)) = end
            && let Some((class, who)) = self.pipes.seen(pipe, end, (run, tag), |_, _| true)
        {
            self.tell(told, class.name(), class, who);
        }
    }

    fn tell(&mut self, told: &mut policy::persist::Told, key: &str, class: Class, (run, tag): (Run, AgentTag)) {
        if told.first(&tag.session, key) {
            self.ready.push(Told { run, tag, class });
        }
    }

    /// What tells since the last call.
    pub fn take(&mut self) -> Vec<Told> {
        std::mem::take(&mut self.ready)
    }
}
