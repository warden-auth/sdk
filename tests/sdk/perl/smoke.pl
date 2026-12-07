use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/../../../sdk/perl";
use WardenAuth;

sub step {
    my ($n, $ok, $what) = @_;
    return if $ok;
    print "step $n failed: $what\n";
    exit 1;
}

my %cfg = (app_id => $ENV{WARDEN_APP_ID}, version => '1.0', api_url => $ENV{WARDEN_API_URL});
my $key = $ENV{WARDEN_KEY};

my $ok = eval { WardenAuth->new(%cfg, public_key => '11' x 32)->init; 1 };
step(1, !$ok && lc("$@") =~ /signature/, $ok ? 'wrong public key accepted' : "$@");

my $app = WardenAuth->new(%cfg, public_key => $ENV{WARDEN_PUBLIC_KEY});
$app->hwid('smoke-hwid-machine-a');
$app->init;
step(2, defined $app->session_id, 'no session');
step(3, $app->license($key)->{username} eq $key, 'username');
step(4, $app->var('motd') eq 'hello world', 'motd');
$app->set_var('smoke', '42');
step(5, $app->get_var('smoke') eq '42', 'getvar');
step(6, $app->check, 'check');

step(9, unpack('H*', $app->file($ENV{WARDEN_FILE_ID})) eq $ENV{WARDEN_FILE_HEX}, 'file contents');
step(10, index($app->webhook('site', params => 'nuget/index.json') // '', 'PackageBaseAddress') >= 0, 'webhook');
my $tag = $ENV{WARDEN_CHAT_TAG};
$app->chat_send('general', $tag);
step(11, scalar(grep { ($_->{message} // '') eq $tag } @{ $app->chat_get('general') }), 'chat');
$app->log("smoke log $tag");
step(12, 1, 'log');
step(13, scalar(grep { $_ eq $key } @{ $app->fetch_online }), 'fetch_online');
step(14, $app->fetch_stats->{num_keys} >= 1, 'fetch_stats');
step(15, !$app->check_blacklist, 'check_blacklist');
step(16, $app->tamper('hook', 'smoke')->{action} eq 'continue', 'tamper');

my $other = WardenAuth->new(%cfg, public_key => $ENV{WARDEN_PUBLIC_KEY});
$other->hwid('smoke-hwid-machine-b');
$other->init;
$ok = eval { $other->license($key); 1 };
step(7, !$ok && ("$@" =~ /another machine/ || lc("$@") =~ /mismatch/), $ok ? 'second machine accepted' : "$@");

$app->logout;
step(8, !defined $app->session_id, 'logout');
print "SMOKE OK\n";
