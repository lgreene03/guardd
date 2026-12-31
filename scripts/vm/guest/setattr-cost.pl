#!/usr/bin/perl
# A timed loop of setattrlist(2) calls on one file, for setattr-cost.sh.
# Run by admin, in no session.
#   perl setattr-cost.pl FILE CALLS KIND
# KIND is modtime, which sets ATTR_CMN_MODTIME (0x400), a call guardd's main
# client answers in its handler, or crtime, which sets ATTR_CMN_CRTIME
# (0x200), a call its worker judges (sys/attr.h; SYS_setattrlist is 221 in
# the macOS SDK's sys/syscall.h). Each sets the file's time to now. Prints
# one line: KIND, the calls made, the seconds they took, the microseconds a
# call, and how many failed.
use strict;
use warnings;
use Time::HiRes qw(time);

my ($file, $calls, $kind) = @ARGV;
die "usage: setattr-cost.pl FILE CALLS modtime|crtime\n" unless defined $kind && $calls =~ /^[0-9]+$/;
my %bit = (modtime => 0x400, crtime => 0x200);
die "kind: modtime or crtime\n" unless exists $bit{$kind};
my $al = pack("SSLLLLL", 5, 0, $bit{$kind}, 0, 0, 0, 0);
my $ts = pack("qq", int(time), 0);
my $failed = 0;
my $t0 = time;
for (1 .. $calls) {
	$failed++ if syscall(221, $file, $al, $ts, 16, 0) != 0;
}
my $took = time - $t0;
printf "%s %d calls %.3f s %.3f us_a_call %d failed\n", $kind, $calls, $took, $took * 1e6 / $calls, $failed;
