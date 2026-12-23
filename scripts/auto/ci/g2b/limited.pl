#!/usr/bin/perl
# G2b stage 1, B3: runs a program for at most <seconds>, with everything it
# started (macOS has no timeout(1)).
#
#   limited.pl <seconds> <grace seconds> <program> [word]...
#
# At the limit, or when this program gets a TERM, INT or HUP itself, the
# program's whole process group gets TERM, and what is left of it after the
# grace time KILL. The group and not the program alone: a shell runs its trap
# only when the child in front of it has ended. A child that made a session of
# its own is not reached; g2b-exit.sh looks for those.
# Exit: the program's own, 128 and its signal's number, 124 at the limit, 127
# when it cannot be started, 125 for words that are none.
use strict;
use warnings;
use POSIX ();
my ($secs, $grace, @cmd) = @ARGV;
unless (@cmd && $secs =~ /^[0-9]+$/ && $grace =~ /^[0-9]+$/) {
	print STDERR "usage: limited.pl <seconds> <grace seconds> <program> [word]...\n";
	exit 125;
}
# The handlers come before the fork, and the signals wait from before it until
# each side is ready: one that lands in between ends neither this program
# without the other nor the child's copy of a handler unheard.
my $told = 0;
$SIG{$_} = sub { $told = 1 } for qw(TERM INT HUP);
my $held = POSIX::SigSet->new(POSIX::SIGTERM(), POSIX::SIGINT(), POSIX::SIGHUP());
my $was = POSIX::SigSet->new();
POSIX::sigprocmask(POSIX::SIG_BLOCK(), $held, $was);
exit 124 if $told;    # nothing was started
my $pid = fork();
exit 125 unless defined $pid;
if (!$pid) {
	POSIX::setpgid(0, 0);
	$SIG{$_} = 'DEFAULT' for qw(TERM INT HUP);
	POSIX::sigprocmask(POSIX::SIG_SETMASK(), $was);
	{ no warnings; exec { $cmd[0] } @cmd; }
	print STDERR "limited.pl: $cmd[0]: $!\n";
	POSIX::_exit(127);
}
# From both sides, so that it is done before either goes on.
POSIX::setpgid($pid, $pid);
POSIX::sigprocmask(POSIX::SIG_SETMASK(), $was);
my $status;
my $wait = sub {    # until it has ended, or $_[0] seconds went by
	my $end = time + $_[0];
	while (1) {
		if (waitpid($pid, POSIX::WNOHANG()) == $pid) { $status = $?; return 1 }
		return 0 if time >= $end || ($told && $_[1]);
		select undef, undef, undef, 0.1;
	}
};
if (!$wait->($secs, 1)) {
	print STDERR "limited.pl: ", ($told ? "told to stop" : "$secs s are over"), ": TERM, then KILL after $grace s\n";
	kill 'TERM', -$pid;
	$wait->($grace, 0);
	kill 'KILL', -$pid;
	waitpid $pid, 0 unless defined $status;
	exit 124;
}
exit(($status & 127) ? 128 + ($status & 127) : $status >> 8);
