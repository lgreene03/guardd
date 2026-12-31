#!/usr/bin/perl
# Bounds for the IDE check (scripts/vm/guest/ide.sh), so that no step can
# hang the check and no trace can fill the guest's disk. Run as root
# through sudo, so it can stop root's calls and eslogger.
#
#   call SECONDS PID
#       PID, a call ide.sh started in the background, and every process
#       below it: SIGTERM once SECONDS have passed with PID still there,
#       SIGKILL 5 s later. Ends as soon as PID has: 0 if PID ended by
#       itself, 3 if it was stopped.
#   run SECONDS SHELL ESLOGGER CAP
#       leaves at once for a session of its own, then watches one run until
#       its shell, pid SHELL, ends: eslogger, pid ESLOGGER, is stopped once
#       its trace passes CAP bytes; once the shell has ended, eslogger and
#       the run's processes are stopped if they are still there; once
#       SECONDS have passed, the shell and everything below it too. With
#       SHELL 0 there is no shell (a launch by hand): it ends when eslogger
#       does, and stops eslogger once SECONDS have passed.
#       Its paths reach it through its environment, so its own command
#       line names none of the check's folders, which ide.sh's searches
#       would find: WATCH_TRACE, eslogger's trace; WATCH_RESULTS, the
#       results file it appends to; WATCH_NAME, the run's name; WATCH_MATCH,
#       text in the command line of every process of the run (none if
#       empty).
#
# It acts only when a run went wrong, so every line it appends says FAILED,
# a harness error. eslogger is stopped only while its pid is still
# eslogger's, so a reused pid is never stopped.
use strict;
use warnings;
use POSIX ();

my $mode = shift(@ARGV) // '';

sub usage {
	print STDERR "usage: ide-watchdog.pl call SECONDS PID | run SECONDS SHELL ESLOGGER CAP\n";
	exit 2;
}

# PID and the pids of every process below it.
sub tree {
	my ($root) = @_;
	my %kids;
	for (`/bin/ps -axo pid=,ppid=`) {
		my ($p, $pp) = split;
		next unless defined $pp && $p =~ /^\d+$/ && $pp =~ /^\d+$/ && $p != $pp;
		push @{ $kids{$pp} }, $p;
	}
	my (@out, %seen);
	my @queue = ($root);
	while (@queue) {
		my $p = shift @queue;
		next if $seen{$p}++;
		push @out, $p;
		push @queue, @{ $kids{$p} || [] };
	}
	return @out;
}

# The pids of every process whose command line holds TEXT, this one aside.
sub holding {
	my ($text) = @_;
	return () if !defined $text || $text eq '';
	my @out;
	for (`/bin/ps -axww -o pid=,command=`) {
		next unless /^\s*(\d+)\s(.*)$/;
		push @out, $1 if $1 != $$ && index($2, $text) >= 0;
	}
	return @out;
}

# SIGTERM to each pid, then SIGKILL to those still there after GRACE
# seconds. Never launchd, the kernel or this process.
sub stop {
	my ($grace, @pids) = @_;
	@pids = grep { $_ > 1 && $_ != $$ } @pids;
	return unless @pids;
	kill 'TERM', @pids;
	for (1 .. $grace * 5) {
		last unless grep { kill 0, $_ } @pids;
		select undef, undef, undef, 0.2;
	}
	my @left = grep { kill 0, $_ } @pids;
	kill 'KILL', @left if @left;
}

sub is_eslogger {
	my ($p) = @_;
	return 0 unless $p > 1 && kill 0, $p;
	my $c = `/bin/ps -o comm= -p $p`;
	return $c =~ m{(?:^|/)eslogger\s*$} ? 1 : 0;
}

sub note {
	my ($text) = @_;
	my $f = $ENV{WATCH_RESULTS} // '';
	return if $f eq '';
	if (open(my $fh, '>>', $f)) {
		print $fh (($ENV{WATCH_NAME} || 'ide') . ": watchdog: FAILED: $text\n");
		close $fh;
	}
}

if ($mode eq 'call') {
	my ($secs, $pid) = @ARGV;
	usage() unless @ARGV == 2 && $secs =~ /^\d+$/ && $pid =~ /^\d+$/ && $pid > 1;
	my $end = time + $secs;
	while (kill 0, $pid) {
		if (time >= $end) {
			stop(5, tree($pid));
			exit 3;
		}
		select undef, undef, undef, 0.2;
	}
	exit 0;
}

if ($mode eq 'run') {
	usage() unless @ARGV == 4 && !grep { !/^\d+$/ } @ARGV;
	my ($secs, $shell, $es, $cap) = @ARGV;
	defined(my $child = fork) or die "fork: $!\n";
	exit 0 if $child;
	POSIX::setsid();
	my $trace = $ENV{WATCH_TRACE} // '';
	my $match = $ENV{WATCH_MATCH} // '';
	my $end = time + $secs;
	my $capped = 0;
	while (1) {
		if (!$capped && $trace ne '' && (-s $trace // 0) > $cap && is_eslogger($es)) {
			note("eslogger's trace passed $cap bytes, so eslogger, pid $es, was stopped and the trace ends there");
			stop(10, $es);
			$capped = 1;
		}
		if ($shell > 1 ? !kill(0, $shell) : !is_eslogger($es)) {
			# The run's shell has ended, or, with none, the trace has.
			if (is_eslogger($es)) {
				note("the run's shell ended with eslogger, pid $es, still running; it was stopped");
				stop(10, $es);
			}
			my @m = holding($match);
			if (@m) {
				note("processes of the run were still there after its shell ended, and were stopped: @m");
				stop(5, @m);
			}
			exit 0;
		}
		if (time >= $end) {
			if ($shell > 1) {
				note("the run was still going after $secs s, so it was stopped");
				# The shell's own trap stops the IDE, the trace and the stand-in
				# models once its foreground call ends, so that call is stopped
				# first; then the shell has 60 s for its clean-up.
				my @below = grep { $_ != $shell } tree($shell);
				kill 'TERM', $shell;
				stop(5, @below);
				for (1 .. 300) {
					last unless kill 0, $shell;
					select undef, undef, undef, 0.2;
				}
				if (kill 0, $shell) {
					my @all = grep { $_ > 1 && $_ != $$ } tree($shell);
					kill 'KILL', @all if @all;
				}
			} else {
				note("the trace was still running after $secs s, so eslogger, pid $es, was stopped");
			}
			stop(10, $es) if is_eslogger($es);
			my @m = holding($match);
			stop(5, @m) if @m;
			exit 0;
		}
		sleep 1;
	}
}

usage();
