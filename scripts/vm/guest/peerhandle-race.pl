#!/usr/bin/perl
# The race of a closed connection's handle taken by another, for
# scripts/vm/guest/peerhandle.sh. For each trial a child of this process
# connects to Guard's SSH agent proxy, sends one request, which adds a key of
# its own to the agent, waits a time, and closes its end; in the trials named
# reuse it then makes sockets at once, one of which may take the closed end's
# handle, while in those named control it makes none. Whether the key is then
# in the agent says whether the request was passed on; the proxy's line for
# the child's pid says why. The children are processes of the developer's,
# in no session, so a request passed on is passed on whole.
#
# Usage: perl peerhandle-race.pl PROXY KEYDIR REPS DELAY_US...
#   PROXY   the proxy's socket
#   KEYDIR  holds k1, k2, ..., unencrypted ed25519 keys, one for each trial
#   REPS    how many trials of each kind at each delay
# One line for each trial on standard output:
#   N PID MODE DELAY_US COMMENT EXIT
use strict;
use warnings;
use IO::Socket::UNIX;
use Socket qw(AF_UNIX SOCK_STREAM PF_UNSPEC);
use Time::HiRes qw(usleep);
use MIME::Base64 qw(decode_base64);
use POSIX ();

$SIG{PIPE} = 'IGNORE';
my ($proxy, $dir, $reps, @delays) = @ARGV;
die "usage: peerhandle-race.pl PROXY KEYDIR REPS DELAY_US...\n" unless defined $dir && ($proxy eq '--message' || (defined $reps && @delays));

# An OpenSSH private key file holding one unencrypted ed25519 key, as the
# agent's SSH2_AGENTC_ADD_IDENTITY message, number 17: the key's type, its
# public and private parts and its comment, each a string, as the private
# part of the file holds them; with its length before it. Gives the message
# and the comment.
sub add_message {
	my ($file) = @_;
	open my $f, '<', $file or die "cannot read $file: $!\n";
	my $b64 = join '', grep { !/^-----/ } <$f>;
	close $f;
	my $raw = decode_base64($b64);
	my $magic = "openssh-key-v1\0";
	substr($raw, 0, length $magic) eq $magic or die "$file is not an OpenSSH private key\n";
	my $p = length $magic;
	my $string = sub {
		my $n = unpack 'N', substr($raw, $p, 4);
		my $s = substr($raw, $p + 4, $n);
		$p += 4 + $n;
		return $s;
	};
	my $cipher = $string->();
	my $kdf = $string->();
	$string->();
	$cipher eq 'none' && $kdf eq 'none' or die "$file is encrypted\n";
	my $keys = unpack 'N', substr($raw, $p, 4);
	$p += 4;
	$keys == 1 or die "$file holds $keys keys\n";
	$string->();
	# The private part: two check words, then the key and its comment.
	$raw = $string->();
	$p = 8;
	my $type = $string->();
	my $public = $string->();
	my $private = $string->();
	my $comment = $string->();
	$type eq 'ssh-ed25519' or die "$file is a $type key\n";
	my $s = sub { return pack('N', length $_[0]) . $_[0] };
	my $body = chr(17) . $s->($type) . $s->($public) . $s->($private) . $s->($comment);
	return (pack('N', length $body) . $body, $comment);
}

# Only the message, for a check of it against what ssh-add sends.
if ($proxy eq '--message') {
	my ($m) = add_message($dir);
	print unpack('H*', $m), "\n";
	exit 0;
}

# Each kind at each delay REPS times, shuffled the same way each run, so
# that a change in the guest's load falls on both kinds alike.
my @trials;
for my $mode (qw(control reuse)) {
	for my $d (@delays) {
		push @trials, [$mode, $d] for 1 .. $reps;
	}
}
srand(29);
for (my $i = $#trials; $i > 0; $i--) {
	my $j = int rand($i + 1);
	@trials[$i, $j] = @trials[$j, $i];
}

$| = 1;
my $n = 0;
for my $t (@trials) {
	$n++;
	my ($mode, $delay) = @$t;
	my ($message, $comment) = add_message("$dir/k$n");
	my $pid = fork;
	defined $pid or die "cannot fork: $!\n";
	if ($pid == 0) {
		# Time for guardd to have seen the fork, so lineage knows the child.
		usleep(30_000);
		my $c = IO::Socket::UNIX->new(Type => SOCK_STREAM, Peer => $proxy) or POSIX::_exit(3);
		defined syswrite($c, $message) or POSIX::_exit(4);
		usleep($delay) if $delay;
		close $c;
		my @made;
		if ($mode eq 'reuse') {
			for (1 .. 16) {
				socketpair(my $x, my $y, AF_UNIX, SOCK_STREAM, PF_UNSPEC) or last;
				push @made, $x, $y;
			}
		}
		# Held while guardd may read this process's descriptors.
		usleep(50_000);
		POSIX::_exit(0);
	}
	waitpid($pid, 0);
	print "$n $pid $mode $delay $comment ", $? >> 8, "\n";
	# The proxy writes at most 20 lines a second.
	usleep(80_000);
}
