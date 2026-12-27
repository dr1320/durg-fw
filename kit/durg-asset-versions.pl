#!/usr/bin/perl
# KIT_VERSION="2026-11-16.46"
# DURG-FW: the web assets served by the GUI and the captive portal name no third-party library version
# (Bootstrap, jQuery, Chart.js, d3, moment, ...), so a scanner cannot map them to a release and its CVEs.
#
#   perl durg-asset-versions.pl [-c] <file>...
#
# Version numbers are removed from banner comments (the copyright and licence text stays), and the version
# constants in the code keep only the major number ("3.4.1" -> "3"), which is all the libraries compare
# (Bootstrap checks the jQuery major version, bootstrap-select and bootstrap-dialog check the Bootstrap one).
# -c: change nothing; list the files that still carry a version and exit 1 if there is one.
use strict;
use warnings;

my $check = 0;
if (@ARGV && $ARGV[0] eq '-c') { $check = 1; shift @ARGV; }
my $VER = qr/\d+(?:\.\d+)+(?:-[0-9A-Za-z.]+)?/;
my $changed = 0;

sub major { my ($v) = @_; $v =~ /^(\d+)/; return $1; }

# a comment: drop "v1.2.3", "version 1.2.3", "Version: 1.2", "@version 1.2" - never a licence version
sub comment {
	my ($c, $seen) = @_;
	$c =~ s{((?:Licen[cs]e|GPL|LGPL|OFL|CC[ -]BY[\w-]*),?\s+)?([ \t]*)\b((?:[Vv]ersion:?\s*|\@version\s+|v)($VER))}{
		defined $1 ? $1 . $2 . $3 : do { $seen->{$4} = 1; '' }
	}ge;
	# a bare x.y.z after a name ("Font Awesome Free 6.5.1", "nvd3 1.8.6"); dates and years have no dots
	$c =~ s{(?<=[A-Za-z0-9)])[ \t]+(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)\b}{ $seen->{$1} = 1; '' }ge;
	return $c;
}

for my $f (@ARGV) {
	open(my $fh, '<:raw', $f) or die "durg-asset-versions: $f: $!\n";
	my $s = do { local $/; <$fh> };
	close($fh);
	my $o = $s;
	my %seen;
	# banner and licence comments: /*! ... */ anywhere, other /* ... */ and // comments at a line start
	$s =~ s{(/\*!.*?\*/)}{comment($1, \%seen)}gse;
	$s =~ s{((?:\A|\n)[ \t]*)(/\*[^!].*?\*/)}{$1 . comment($2, \%seen)}gse;
	$s =~ s{((?:\A|\n)[ \t]*)(//[^\n]*)}{$1 . comment($2, \%seen)}ge;
	# the same versions quoted in the code (jQuery: var f="3.5.1"; Bootstrap: t.VERSION="3.4.1")
	for my $v (sort { length($b) <=> length($a) } keys %seen) {
		next unless $v =~ /\./;
		my $m = major($v);
		$s =~ s{(["'])\Q$v\E\1}{$1$m$1}g;
	}
	# version constants of libraries without a banner version (d3, moment, luxon, gridstack, lodash, ...)
	$s =~ s{((?<!svg )(?<!xml )\b(?:VERSION|[Vv]ersion|jquery|GDRev)\s*[:=]\s*)(["'])(\d+)\.\d+(?:\.\d+)*(?:-[0-9A-Za-z.]+)?\2}{$1$2$3$2}g;
	# getter style: key:"version",value:function(){return"1.7.5"}  (jqTree)
	$s =~ s{(["']?[Vv]ersion["']?\s*,\s*value\s*:\s*function\s*\(\)\s*\{\s*return\s*)(["'])(\d+)\.\d+(?:\.\d+)*\2}{$1$2$3$2}g;
	# no source map reference (the maps are not shipped)
	$s =~ s{\n?//# sourceMappingURL=[^\n]*}{}g;
	$s =~ s{/\*# sourceMappingURL=[^*]*\*/}{}g;
	next if $s eq $o;
	$changed++;
	if ($check) {
		print "$f\n";
		next;
	}
	open(my $out, '>:raw', "$f.durgtmp") or die "durg-asset-versions: $f.durgtmp: $!\n";
	print $out $s;
	close($out) or die "durg-asset-versions: $f.durgtmp: $!\n";
	my @st = stat($f);
	chmod($st[2] & 07777, "$f.durgtmp");
	rename("$f.durgtmp", $f) or die "durg-asset-versions: $f: $!\n";
	print "$f\n";
}
exit($check && $changed ? 1 : 0);
