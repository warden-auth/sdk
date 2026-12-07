# Warden Perl example.
# 1. Fill in the block below from the Warden dashboard
#    (Dashboard -> your app -> Overview -> Credentials card: Application ID, Public key, API URL).
# 2. Run:  perl main.pl

use strict;
use warnings;
use FindBin;
use lib $FindBin::Bin;
use POSIX qw(strftime);
use WardenAuth;

# ---- Application credentials (replace with the values from your dashboard) ----
my $APP_ID     = 'YOUR_APP_ID';
my $PUBLIC_KEY = 'YOUR_PUBLIC_KEY';
my $VERSION    = '1.0';
my $API_URL    = 'https://wardenauth.dev/api/v1';
# -------------------------------------------------------------------------------

$| = 1;

sub ask {
    print shift;
    my $line = <STDIN> // '';
    $line =~ s/^\s+|\s+$//g;
    return $line;
}

sub fmt { my $ts = shift; return $ts ? strftime('%Y-%m-%d %H:%M', localtime $ts) : 'never' }

eval {
    my $app = WardenAuth->new(app_id => $APP_ID, public_key => $PUBLIC_KEY, version => $VERSION, api_url => $API_URL);

    print "Connecting...\n";
    $app->init;
    print "Connected.\n\n";

    print "[1] Login\n[2] Register\n[3] Upgrade (add a key to an account)\n[4] License key only\n";
    my $choice = ask("\nChoose an option: ");
    my $user;
    if    ($choice eq '1') { $user = $app->login(ask('Username: '), ask('Password: ')) }
    elsif ($choice eq '2') { $user = $app->register(ask('Username: '), ask('Password: '), ask('License key: ')) }
    elsif ($choice eq '3') {
        $app->upgrade(ask('Username: '), ask('License key: '));
        print "Upgraded. Log in to use the new subscription.\n";
    }
    elsif ($choice eq '4') { $user = $app->license(ask('License key: ')) }
    else                   { print "Unknown option.\n" }

    if ($user) {
        print "\nLogged in as $user->{username}\n";
        print "  IP address:   $user->{ip}\n";
        print '  Created:      ', fmt($user->{create_date}), "\n";
        print '  Last login:   ', fmt($user->{last_login}), "\n";
        print "  Subscriptions:\n";
        print "    - $_->{name} (level $_->{level}), expires ", fmt($_->{expiry}), "\n" for @{ $user->{subscriptions} };

        # Your application code goes here. For example, read a server-side variable:
        #   my $motd = $app->var('motd');

        print "\nSession valid: ", ($app->check ? 'true' : 'false'), "\n";
    }
    1;
} or print "\nError: $@\n";

ask("\nPress Enter to exit...");
