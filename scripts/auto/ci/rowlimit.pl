#!/usr/bin/perl
# G2b P-C fix round 3: a hard time limit on one row of root-macos-pi.sh.
# macOS has no timeout(1) (GNU coreutils' is not on GitHub's images), and
# `perl -e 'alarm N; exec ...'` kills only the program it became, not what
# that program started: run 50409650877's T4 row waited 2.5 h on a stand-in
# model its own sudo kept alive. CI only.
#
#   rowlimit.pl SECONDS ROW PROGRAM [ARGUMENT...]
#
# Runs PROGRAM in a process group of its own and waits for it.
#  - In time: whatever PROGRAM left is killed as below (a row leaves
#    nothing, so no background child holds a command substitution's pipe),
#    and rowlimit.pl exits with PROGRAM's status (128 + n for signal n).
#  - At the limit: the group, every descendant of PROGRAM and of the
#    group's members (by parent pid, so one that left for a group or
#    session of its own, as Pi's bash tool does, too) and each
#    descendant's group are killed with SIGKILL, until
#    ps shows none; "  FAIL: ROW: timed out after SECONDS s" goes to stderr
#    (outside any substitution) and ROW to the file DERM_CI_ROWLIMIT_LOG
#    names, if it does; the exit is 124.
#  - On SIGTERM, SIGINT or SIGHUP: as at the limit, without the report;
#    the exit is 128 + the signal (turn() stops its stand-in this way).
# Exit 2 on a bad call, 127 if PROGRAM cannot be run.
# Perl core modules only (POSIX, Time::HiRes); ps -A -o pid=,ppid=,pgid=,stat=
# reads the same on macOS and Linux.

use strict;
use warnings;
use POSIX qw(WNOHANG);
use Time::HiRes qw(time sleep);

my ($secs, $row, @cmd) = @ARGV;
unless (defined $secs && $secs =~ /\A[1-9][0-9]{0,5}\z/ && defined $row && length $row && @cmd) {
	print STDERR "usage: rowlimit.pl SECONDS ROW PROGRAM [ARGUMENT...]\n";
	exit 2;
}

my $stop = 0;
$SIG{$_} = sub { $stop = $_[0] } for qw(TERM INT HUP);

my $pid = fork;
unless (defined $pid) {
	print STDERR "rowlimit: fork: $!\n";
	exit 2;
}
if ($pid == 0) {
	$SIG{$_} = 'DEFAULT' for qw(TERM INT HUP);
	setpgrp(0, 0);
	{ no warnings 'exec'; exec { $cmd[0] } @cmd; }
	print STDERR "rowlimit: $cmd[0]: $!\n";
	POSIX::_exit(127);
}
# Both sides set the group, so it is there before any kill below.
setpgrp($pid, $pid);
my $mine = getpgrp(0);

# pid => [ppid, pgid] of every live (not zombie) process.
sub table {
	my %t;
	open(my $ps, '-|', 'ps', '-A', '-o', 'pid=', '-o', 'ppid=', '-o', 'pgid=', '-o', 'stat=') or return \%t;
	while (<$ps>) {
		my ($p, $pp, $g, $st) = split;
		next unless defined $st && $p =~ /\A[0-9]+\z/;
		next if $st =~ /\AZ/;
		$t{$p} = [$pp, $g];
	}
	close $ps;
	return \%t;
}

# Kill PROGRAM's tree: the group it leads, every descendant (by parent pid)
# of PROGRAM and of each member of that group, and each descendant's group.
# The members are seeds too because, once PROGRAM has ended, what it left
# in its group (a shell running a background function, say) is where the
# rest hangs from: a nested rowlimit.pl's program sits in a group of its
# own. Rounds until ps shows none, at most 50. Never this process, its
# group, or pids 0 and 1.
sub sweep {
	my %below = ($pid => 1);    # kept over rounds: a reparented one stays known
	for my $round (1 .. 50) {
		my $t = table();
		for my $p (keys %$t) {
			$below{$p} = 1 if $t->{$p}[1] == $pid;
		}
		my $grew = 1;
		while ($grew) {
			$grew = 0;
			for my $p (keys %$t) {
				next if $below{$p} || !$below{$t->{$p}[0]};
				$below{$p} = 1;
				$grew = 1;
			}
		}
		my %groups = ($pid => 1);
		my %kill;
		for my $p (keys %below) {
			next unless $t->{$p};
			$kill{$p} = 1;
			$groups{$t->{$p}[1]} = 1;
		}
		delete @groups{$mine, 0, 1};
		for my $p (keys %$t) {
			$kill{$p} = 1 if $groups{$t->{$p}[1]};
		}
		delete @kill{$$, 0, 1};
		waitpid($pid, WNOHANG);
		last unless %kill;
		kill 'KILL', -$_ for keys %groups;
		kill 'KILL', $_ for keys %kill;
		sleep 0.1;
	}
	waitpid($pid, WNOHANG);
}

my $deadline = time + $secs;
my $status;
while (1) {
	my $r = waitpid($pid, WNOHANG);
	if ($r == $pid) { $status = $?; last; }
	if ($stop) {
		sweep();
		exit 128 + ($stop eq 'TERM' ? 15 : $stop eq 'INT' ? 2 : 1);
	}
	if (time >= $deadline) {
		print STDERR "  FAIL: $row: timed out after $secs s\n";
		if (my $log = $ENV{DERM_CI_ROWLIMIT_LOG}) {
			if (open(my $fh, '>>', $log)) { print $fh "$row\n"; close $fh; }
		}
		sweep();
		exit 124;
	}
	sleep 0.1;
}
sweep();
exit(($status & 127) ? 128 + ($status & 127) : $status >> 8);
