# sdk/PROTOCOL.md §3-4 against tests/sdk/run_conformance.py's mock server.
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/../../../sdk/perl";
use Scalar::Util qw(blessed);
use WardenAuth;

my @failures;
open my $fh, '<', $ENV{WARDEN_CONF_CASES} or die "cases: $!";
while (my $line = <$fh>) {
    $line =~ s/\s+$//;
    next if $line eq '' || $line =~ /^#/;
    my ($name, $expect) = split ' ', $line;
    my $app = WardenAuth->new(app_id => $name, public_key => $ENV{WARDEN_CONF_PUBLIC_KEY}, version => '1.0', api_url => $ENV{WARDEN_CONF_URL});
    $app->hwid('conformance-hwid');
    my $ok = eval { $app->init; 1 } ? 1 : 0;
    my $err = $@;
    my $message = $ok ? '' : (blessed($err) && $err->isa('WardenAuth::Error') ? $err->message : "$err");
    push @failures, "$name: died with a plain error instead of WardenAuth::Error: $err" if !$ok && !(blessed($err) && $err->isa('WardenAuth::Error'));

    if ($expect eq 'ok') {
        push @failures, "$name: expected success, got \"$message\"" if !$ok || ($app->session_id // '') ne 'conformance-session';
    }
    elsif ($ok) { push @failures, "$name: accepted, expected rejection ($expect)" }
    elsif ($expect ne 'error' && index(lc $message, lc $expect) < 0) { push @failures, "$name: message \"$message\" should mention \"$expect\"" }
    elsif (defined $app->session_id) { push @failures, "$name: rejected response still set a session" }
}

print @failures ? join("\n", @failures) . "\n" : "CONFORMANCE OK\n";
exit(@failures ? 1 : 0);
