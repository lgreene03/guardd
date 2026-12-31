use strict;
use warnings;
use Time::HiRes qw(clock_gettime CLOCK_MONOTONIC sleep);

# signal.pl PID LOG TEXT DELAY DEADLINE: sends SIGUSR1 to PID DELAY seconds
# after the file LOG holds TEXT, reading it every 20 ms and doing nothing else
# between the line and the signal. LOG need not be there yet. Sends nothing and
# ends when DEADLINE, a time in seconds on the monotonic clock, is reached or
# PID has ended. Says how it ended in the file LOG.signal, one word: sent, or
# none, and its own process id in LOG.pid from the start, so that whoever ends
# the shadow can end it.
my ($pid, $log, $text, $delay, $deadline) = @ARGV;
defined $deadline or die "usage: signal.pl PID LOG TEXT DELAY DEADLINE\n";

sub finish {
	my ($said) = @_;
	my $to = "$log.signal";
	open(my $f, '>', "$to.new") or exit 1;
	print $f "$said\n";
	close($f) or exit 1;
	rename("$to.new", $to) or exit 1;
	exit 0;
}

sub over {
	my $alive = kill(0, $pid) || $!{EPERM};
	return !$alive || clock_gettime(CLOCK_MONOTONIC) >= $deadline;
}

if (open(my $mine, '>', "$log.pid")) {
	print $mine "$$\n";
	close($mine);
}

my $in;
until (open($in, '<', $log)) {
	finish('none') if over();
	sleep(0.02);
}
my $seen = '';
while (1) {
	my $n = sysread($in, my $chunk, 65536);
	if ($n) {
		$seen .= $chunk;
		last if index($seen, $text) >= 0;
		$seen = substr($seen, -(length($text) - 1)) if length($seen) >= length($text);
		next;
	}
	finish('none') if over();
	sleep(0.02);
}
sleep($delay) if $delay > 0;
finish(kill('USR1', $pid) ? 'sent' : 'none');
