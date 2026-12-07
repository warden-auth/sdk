package WardenAuth;

# Warden Perl SDK: a single module using only core Perl (5.20+).
#
#   use lib '.';
#   use WardenAuth;
#   my $app = WardenAuth->new(app_id => 'YOUR_APP_ID', public_key => 'YOUR_PUBLIC_KEY',
#                             version => '1.0', api_url => 'https://wardenauth.dev/api/v1');
#   $app->init;
#   my $user = $app->license($key);
#
# Every response is verified against your application's Ed25519 public key, and the nonce
# and timestamp are checked, so a fake or tampered auth server is rejected. Errors are thrown
# as WardenAuth::Error objects (->message, ->response).
#
# Signatures use CryptX (Crypt::PK::Ed25519) when it's installed, otherwise a built-in RFC 8032
# verifier on core Math::BigInt. HTTPS needs IO::Socket::SSL, like any HTTP::Tiny client.

use strict;
use warnings;

use Digest::SHA qw(sha256_hex sha512);
use HTTP::Tiny;
use JSON::PP;
use Sys::Hostname qw(hostname);

our $VERSION = '1.2.0';
use constant MAX_CLOCK_SKEW => 300;    # seconds

my $JSON = JSON::PP->new->utf8->canonical;

{
    package WardenAuth::Error;
    use overload '""' => sub { $_[0]{message} }, fallback => 1;
    sub new { my ($class, $message, $response) = @_; bless { message => $message, response => $response || {} }, $class }
    sub message  { $_[0]{message} }
    sub response { $_[0]{response} }
    sub throw    { my $class = shift; die $class->new(@_) }
}

sub _fail { WardenAuth::Error->throw(@_) }

sub new {
    my ($class, %args) = @_;
    my $key = $args{public_key} // '';
    _fail('Invalid public key. Copy it from the Warden dashboard.') unless $key =~ /\A[0-9a-fA-F]{64}\z/;
    (my $url = $args{api_url} // 'https://wardenauth.dev/api/v1') =~ s{/+\z}{};
    return bless {
        app_id     => $args{app_id},
        version    => $args{version} // '1.0',
        api_url    => $url,
        public_key => pack('H*', $key),
        hwid       => hardware_id(),
        headers    => {},
        session_id => undef,
        user       => undef,
        app_info   => { num_users => 0, num_online_users => 0, num_keys => 0, version => undef },
        http       => HTTP::Tiny->new(timeout => 15, agent => "warden-perl/$VERSION"),
    }, $class;
}

# Accessors. hwid may be set before init() to override the machine id.
sub hwid       { my $self = shift; $self->{hwid} = shift if @_; $self->{hwid} }
sub headers    { $_[0]{headers} }       # extra HTTP headers sent with every request
sub session_id { $_[0]{session_id} }
sub user       { $_[0]{user} }
sub app_info   { $_[0]{app_info} }

# --- transport -------------------------------------------------------------------------

sub _nonce {
    my $bytes = '';
    if (open my $fh, '<:raw', '/dev/urandom') {
        read $fh, $bytes, 16;
        close $fh;
    }
    # No /dev/urandom (Windows): hash the clock, pid and address-space randomness.
    $bytes = substr(sha512(join '|', $bytes, time, $$, rand, {} . '', times), 0, 16) if length $bytes < 16;
    return unpack 'H*', $bytes;
}

sub _request {
    my ($self, $type, %params) = @_;
    my $nonce   = _nonce();
    my %payload = (type => $type, app_id => $self->{app_id}, nonce => $nonce);
    $payload{sessionid} = $self->{session_id} if defined $self->{session_id} && $type ne 'init';
    for my $k (keys %params) { $payload{$k} = "$params{$k}" if defined $params{$k} }

    my $res = $self->{http}->post($self->{api_url}, {
        headers => { 'content-type' => 'application/json', %{ $self->{headers} } },
        content => $JSON->encode(\%payload),
    });
    # HTTP::Tiny reports connection failures as status 599.
    _fail("Could not reach the Warden server: $res->{content}") if $res->{status} == 599;

    my $raw       = $res->{content} // '';
    my $signature = $res->{headers}{'x-warden-signature'};
    my $timestamp = $res->{headers}{'x-warden-timestamp'};
    unless (defined $signature && defined $timestamp) {
        my $data = eval { $JSON->decode($raw) };
        _fail(ref $data eq 'HASH' && defined $data->{message} ? $data->{message} : "Unexpected response (HTTP $res->{status})");
    }

    my $valid = $signature =~ /\A[0-9a-fA-F]{128}\z/
        && WardenAuth::Ed25519::verify(pack('H*', $signature), "$timestamp.$raw", $self->{public_key});
    _fail('Response signature is invalid. The server may be spoofed.') unless $valid;
    _fail('Response timestamp is outside the allowed window. Check your system clock.') if abs(time - $timestamp) > MAX_CLOCK_SKEW;

    my $data = eval { $JSON->decode($raw) };
    _fail('Malformed response.') unless ref $data eq 'HASH';
    _fail('Response nonce mismatch (possible replay).') unless ($data->{nonce} // '') eq $nonce;
    _fail($data->{message} // 'Request failed', $data) unless $data->{success} && JSON::PP::is_bool($data->{success});
    return $data;
}

sub _set_user {
    my ($self, $data) = @_;
    my $info = $data->{info} || {};
    my @subs = map {
        { name => $_->{subscription}, level => $_->{level} // 0, expiry => $_->{expiry} // 0, time_left => $_->{timeleft} // 0 }
    } @{ $info->{subscriptions} || [] };
    return $self->{user} = {
        username      => $info->{username},
        ip            => $info->{ip},
        hwid          => $info->{hwid},
        create_date   => $info->{createdate} // 0,
        last_login    => $info->{lastlogin},
        subscriptions => \@subs,
    };
}

sub _app_info {
    my $d = shift || {};
    return { num_users => $d->{numUsers} // 0, num_online_users => $d->{numOnlineUsers} // 0, num_keys => $d->{numKeys} // 0, version => $d->{version} };
}

# --- API -----------------------------------------------------------------------------

# Starts a session. Must be called before anything else.
sub init {
    my ($self, %opt) = @_;
    my $data = $self->_request('init', ver => $self->{version}, hash => $opt{hash} // file_hash(), hwid => $self->{hwid});
    $self->{session_id} = $data->{sessionid};
    $self->{app_info}   = _app_info($data->{appinfo});
    return;
}

sub login {
    my ($self, $username, $password) = @_;
    return $self->_set_user($self->_request('login', username => $username, pass => $password, hwid => $self->{hwid}));
}

# Creates an account by redeeming a license key.
sub register {
    my ($self, $username, $password, $key, $email) = @_;
    return $self->_set_user($self->_request('register', username => $username, pass => $password, key => $key, email => $email, hwid => $self->{hwid}));
}

# Logs in with just a license key.
sub license {
    my ($self, $key) = @_;
    return $self->_set_user($self->_request('license', key => $key, hwid => $self->{hwid}));
}

sub upgrade {
    my ($self, $username, $key) = @_;
    $self->_request('upgrade', username => $username, key => $key, hwid => $self->{hwid});
    return;
}

# Whether the session is still authenticated.
sub check { my $self = shift; return eval { $self->_request('check'); 1 } ? 1 : 0 }

# Whether this machine's IP or HWID is blacklisted.
sub check_blacklist { my $self = shift; return eval { $self->_request('checkblacklist', hwid => $self->{hwid}); 1 } ? 1 : 0 }

# Fetches a global variable.
sub var { my ($self, $name) = @_; return $self->_request('var', varid => $name)->{value} }

sub get_var { my ($self, $name) = @_; return $self->_request('getvar', var => $name)->{response} }

sub set_var { my ($self, $name, $value) = @_; $self->_request('setvar', var => $name, data => $value); return }

# A file's details without downloading it: a hashref of name, size, sha256, version, and
# release and notes (the dashboard release label and notes, or undef).
sub file_info {
    my ($self, $file_id) = @_;
    my $data = $self->_request('file', fileid => $file_id, meta => '1');
    return { map { $_ => $data->{$_} } qw(name size sha256 version release notes) };
}

# Downloads a file into memory.
sub file {
    my ($self, $file_id) = @_;
    my $data = $self->_request('file', fileid => $file_id);
    if (defined $data->{contents}) {
        require MIME::Base64;
        return MIME::Base64::decode_base64($data->{contents});
    }
    my $res = $self->{http}->get($data->{url});
    _fail('Could not download file.') unless $res->{success};
    return $res->{content};
}

sub webhook {
    my ($self, $web_id, %opt) = @_;
    return $self->_request('webhook', webid => $web_id, params => $opt{params} // '', body => $opt{body}, conttype => $opt{content_type} // 'application/json')->{response};
}

sub log {    ## no critic (ProhibitBuiltinHomonyms)
    my ($self, $message) = @_;
    $self->_request('log', message => $message, pcuser => $ENV{USERNAME} // $ENV{USER} // getlogin() // '');
    return;
}

sub ban { my ($self, $reason) = @_; $self->_request('ban', reason => $reason // ''); return }

# Report tampering your program detected. kind: debugger, tool, hook or modified; detail names what
# was found (e.g. x64dbg.exe). Returns { action, message }: follow the action, continue, refuse
# (stop, and show message) or banned, per the app's tamper setting.
sub tamper {
    my ($self, $kind, $detail) = @_;
    my $data = $self->_request('tamper', kind => $kind, detail => $detail // '', hwid => $self->{hwid});
    return { action => ($data->{action} || 'continue'), message => ($data->{message} // '') };
}

sub fetch_online { my $self = shift; return [ map { $_->{credential} } @{ $self->_request('fetchonline')->{users} || [] } ] }

sub fetch_stats { my $self = shift; return $self->{app_info} = _app_info($self->_request('fetchstats')->{appinfo}) }

sub chat_get {
    my ($self, $channel) = @_;
    return [ map { { author => $_->{author}, message => $_->{message}, timestamp => $_->{timestamp} } } @{ $self->_request('chatget', channel => $channel)->{messages} || [] } ];
}

sub chat_send { my ($self, $channel, $message) = @_; $self->_request('chatsend', channel => $channel, message => $message); return }

sub logout {
    my $self = shift;
    $self->_request('logout');
    $self->{session_id} = undef;
    $self->{user}       = undef;
    return;
}

# SHA-256 of the entry script, for the dashboard's hash check.
sub file_hash {
    return '' unless -f $0;
    my $sha = Digest::SHA->new(256);
    return eval { $sha->addfile($0, 'b'); $sha->hexdigest } // '';
}

# A hashed, stable identifier for this machine.
sub hardware_id {
    my $raw = '';
    if ($^O eq 'MSWin32' || $^O eq 'cygwin' || $^O eq 'msys') {
        # cmd.exe quoting for native Perl; POSIX quoting (and no MSYS path mangling of /v) otherwise.
        local $ENV{MSYS2_ARG_CONV_EXCL} = '*';
        local $ENV{MSYS_NO_PATHCONV}    = 1;
        my $cmd = $^O eq 'MSWin32'
            ? 'reg query "HKLM\SOFTWARE\Microsoft\Cryptography" /v MachineGuid 2>NUL'
            : q{reg query 'HKLM\SOFTWARE\Microsoft\Cryptography' /v MachineGuid 2>/dev/null};
        my $out = `$cmd` // '';
        $raw = $1 if $out =~ /MachineGuid\s+REG_SZ\s+(\S+)/;
    }
    elsif ($^O eq 'darwin') {
        my $out = `ioreg -rd1 -c IOPlatformExpertDevice 2>/dev/null` // '';
        $raw = $1 if $out =~ /"IOPlatformUUID" = "([^"]+)"/;
    }
    else {
        for my $f ('/etc/machine-id', '/var/lib/dbus/machine-id') {
            next unless open my $fh, '<', $f;
            ($raw = <$fh> // '') =~ s/\s+//g;
            last;
        }
    }
    $raw = hostname() if $raw eq '';
    return sha256_hex("warden:$raw");
}

# --- Ed25519 verification (RFC 8032 §5.1.7) ---------------------------------------------

package WardenAuth::Ed25519;

use Math::BigInt try => 'GMP,FastCalc';

my ($P, $L, $D, $SQRT_M1, $BASE);
my $HAS_CRYPTX = eval { require Crypt::PK::Ed25519; 1 };

sub verify {
    my ($sig, $msg, $pub) = @_;
    return 0 unless length $sig == 64 && length $pub == 32;
    if ($HAS_CRYPTX) {
        my $pk = Crypt::PK::Ed25519->new;
        return eval { $pk->import_key_raw($pub, 'public'); $pk->verify_message($sig, $msg) } ? 1 : 0;
    }
    _setup();
    my $A = _decode($pub)               or return 0;
    my $R = _decode(substr($sig, 0, 32)) or return 0;
    my $s = _le(substr($sig, 32));
    return 0 if $s >= $L;
    my $h = _le(Digest::SHA::sha512(substr($sig, 0, 32) . $pub . $msg)) % $L;
    # Check [s]B == R + [h]A, as [s]B + [h](-A) == R, sharing one doubling chain.
    my $negA  = [ ($P - $A->[0]) % $P, $A->[1], $A->[2], ($P - $A->[3]) % $P ];
    my $left  = _double_mul($s, $BASE, $h, $negA);
    return (($left->[0] * $R->[2] - $R->[0] * $left->[2]) % $P == 0 && ($left->[1] * $R->[2] - $R->[1] * $left->[2]) % $P == 0) ? 1 : 0;
}

sub _le { Math::BigInt->from_hex(unpack 'H*', scalar reverse $_[0]) }

sub _inv { my $x = shift; return $x->copy->bmodpow($P - 2, $P) }

sub _setup {
    return if $BASE;
    $P       = Math::BigInt->new(2)**255 - 19;
    $L       = Math::BigInt->new(2)**252 + Math::BigInt->new('27742317777372353535851937790883648493');
    $D       = (Math::BigInt->new(-121665) * _inv(Math::BigInt->new(121666))) % $P;
    $SQRT_M1 = Math::BigInt->new(2)->bmodpow(($P - 1) / 4, $P);
    my $y = (4 * _inv(Math::BigInt->new(5))) % $P;
    my $x = _recover_x($y, 0);
    $BASE = [ $x, $y, Math::BigInt->new(1), ($x * $y) % $P ];
}

sub _recover_x {
    my ($y, $sign) = @_;
    my $x2 = (($y * $y - 1) * _inv($D * $y * $y + 1)) % $P;
    return $sign ? undef : Math::BigInt->new(0) if $x2->is_zero;
    my $x = $x2->copy->bmodpow(($P + 3) / 8, $P);
    $x = ($x * $SQRT_M1) % $P unless (($x * $x - $x2) % $P)->is_zero;
    return undef unless (($x * $x - $x2) % $P)->is_zero;
    $x = $P - $x if ($x->is_odd ? 1 : 0) != $sign;
    return $x;
}

sub _decode {
    my $bytes = shift;
    my $last  = ord substr($bytes, 31, 1);
    my $sign  = $last & 0x80 ? 1 : 0;
    substr($bytes, 31, 1) = chr($last & 0x7f);
    my $y = _le($bytes);
    return undef if $y >= $P;
    my $x = _recover_x($y, $sign);
    return undef unless defined $x;
    return [ $x, $y, Math::BigInt->new(1), ($x * $y) % $P ];
}

# Extended-coordinates point addition.
sub _add {
    my ($p, $q) = @_;
    my $a = (($p->[1] - $p->[0]) * ($q->[1] - $q->[0])) % $P;
    my $b = (($p->[1] + $p->[0]) * ($q->[1] + $q->[0])) % $P;
    my $c = (2 * $p->[3] * $q->[3] * $D) % $P;
    my $d = (2 * $p->[2] * $q->[2]) % $P;
    my ($e, $f, $g, $h) = ($b - $a, $d - $c, $d + $c, $b + $a);
    return [ ($e * $f) % $P, ($g * $h) % $P, ($f * $g) % $P, ($e * $h) % $P ];
}

# [a]X + [b]Y (Shamir's trick).
sub _double_mul {
    my ($a, $X, $b, $Y) = @_;
    my $XY = _add($X, $Y);
    my ($abits, $bbits) = ($a->as_bin, $b->as_bin);
    s/^0b// for $abits, $bbits;
    my $len = length $abits > length $bbits ? length $abits : length $bbits;
    $_ = ('0' x ($len - length $_)) . $_ for $abits, $bbits;
    my $r = [ map { Math::BigInt->new($_) } 0, 1, 1, 0 ];
    for my $i (0 .. $len - 1) {
        $r = _add($r, $r);
        my $pick = substr($abits, $i, 1) . substr($bbits, $i, 1);
        $r = _add($r, $pick eq '11' ? $XY : $pick eq '10' ? $X : $Y) if $pick ne '00';
    }
    return $r;
}

1;
