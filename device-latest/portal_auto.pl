#!/usr/bin/perl
# RDFZ_Web (H3C iMC) captive-portal auto authentication.
#
# - Captures the next successful browser login on wlan0 (AF_PACKET, passive)
#   and stores the submitted userName / userPwd (base64 decoded) in
#   /userdisk/portal_auto/credentials (mode 600) only after the portal replies
#   errorNumber == "1".
# - Polls the network; when the portal intercepts generate_204, fetches the
#   portal login form, fills the saved credentials and submits
#   /portal/pws?t=li&ifEmailAuth=false.  No other portal actions are taken.
#
# Commands:
#   daemon                 run the persistent watcher (single instance)
#   once                   one poll/login cycle (diagnostics)
#   probe                  print probe state and exit 0 only if online
#   set-cred USER PASS     store credentials manually (PASS '-' reads stdin)
#   status                 show daemon/credential/cooldown state

use strict;
use warnings;
use Socket qw(inet_aton);
use IO::Socket::INET;
use IO::Select;
use POSIX qw(strftime WNOHANG);
use JSON::PP;
use MIME::Base64 qw(encode_base64 decode_base64);
use Fcntl qw(:flock O_WRONLY O_CREAT O_TRUNC O_RDWR F_GETFL F_SETFL O_NONBLOCK);
use Time::HiRes qw(time sleep);
use Digest::SHA qw(sha256_hex);
use IO::Uncompress::Gunzip qw(gunzip $GunzipError);

my $BASE_DIR      = $ENV{PORTAL_AUTO_HOME}    || '/userdisk/portal_auto';
my $PORTAL_HOST   = $ENV{PORTAL_AUTO_PORTAL_HOST} || '172.16.27.67';
my $PORTAL_PORT   = $ENV{PORTAL_AUTO_PORTAL_PORT} || 8080;
my $PORTAL_SSID   = $ENV{PORTAL_AUTO_SSID}    || 'RDFZ_Web';
my $PROBE_HOST    = $ENV{PORTAL_AUTO_PROBE_HOST} || 'connect.rom.miui.com';
my $PROBE_PORT    = $ENV{PORTAL_AUTO_PROBE_PORT} || 80;
my $IFACE         = $ENV{PORTAL_AUTO_IFACE}   || 'wlan0';
my $POLL_INTERVAL = $ENV{PORTAL_AUTO_POLL_INTERVAL} || 30;
my $OFFLINE_POLL_FAST   = $ENV{PORTAL_AUTO_OFFLINE_POLL_FAST}   || 1;
my $OFFLINE_POLL_SLOW   = $ENV{PORTAL_AUTO_OFFLINE_POLL_SLOW}   || 5;
my $OFFLINE_FAST_WINDOW = $ENV{PORTAL_AUTO_OFFLINE_FAST_WINDOW} || 30;
my $LOG_FILE      = $ENV{PORTAL_AUTO_LOG}     || '/userdata/applog/portal_auto.log';
my $ENABLE_SNIFFER = exists $ENV{PORTAL_AUTO_ENABLE_SNIFFER} ? ($ENV{PORTAL_AUTO_ENABLE_SNIFFER} ? 1 : 0) : 1;
my $REQUIRE_SSID   = exists $ENV{PORTAL_AUTO_REQUIRE_SSID} ? ($ENV{PORTAL_AUTO_REQUIRE_SSID} ? 1 : 0) : 1;

my $CRED_FILE  = "$BASE_DIR/credentials";
my $STATE_FILE = "$BASE_DIR/state.json";
my $PID_FILE   = "$BASE_DIR/daemon.pid";
my $LOCK_FILE  = "$BASE_DIR/daemon.lock";
my $COOLDOWN_CRED_REJECT = 12 * 3600;

my $last_net_state = '';
my $waiting_creds_logged = 0;
my $last_ssid_skip;
my $SNIFF_PORTAL_ADDR;
my $SNIFF_PORTAL_PORT = $PORTAL_PORT;
my %sniff_conns;

sub ensure_dir {
    unless (-d $BASE_DIR) {
        mkdir($BASE_DIR, 0700) or return 0;
    }
    chmod(0700, $BASE_DIR);
    return 1;
}

sub clean_log {
    my ($s) = @_;
    $s = '' unless defined $s;
    $s =~ s/[\x00-\x1f\x7f]+/ /g;
    $s =~ s/\s{2,}/ /g;
    $s = substr($s, 0, 240);
    return $s;
}

sub logmsg {
    my ($tag, $msg) = @_;
    my $line = strftime('%Y-%m-%d %H:%M:%S', localtime(time()))
        . " [$$][$tag] " . clean_log($msg) . "\n";
    if (open(my $fh, '>>', $LOG_FILE)) {
        print $fh $line;
        close($fh);
    } else {
        print STDERR $line;
    }
}

sub load_credentials {
    return undef unless -f $CRED_FILE;
    open(my $fh, '<', $CRED_FILE) or return undef;
    local $/;
    my $data = <$fh>;
    close($fh);
    my $c = eval { decode_json($data) };
    return undef unless ref($c) eq 'HASH';
    return undef unless defined $c->{username} && length($c->{username});
    return undef unless defined $c->{password} && length($c->{password});
    return $c;
}

sub credentials_signature {
    my ($c) = @_;
    return '' unless $c;
    return sha256_hex($c->{username} . "\0" . $c->{password});
}

sub save_credentials {
    my ($user, $pass, $source) = @_;
    return 0 unless defined $user && length($user) && defined $pass && length($pass);
    ensure_dir();
    my $old = load_credentials();
    if ($old && $old->{username} eq $user && $old->{password} eq $pass) {
        return 0;
    }
    my $json = encode_json({ username => $user, password => $pass });
    my $tmp = "$CRED_FILE.tmp.$$";
    sysopen(my $fh, $tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600)
        or do { logmsg('cred', "cannot write $tmp: $!"); return 0; };
    binmode($fh);
    print $fh $json;
    close($fh) or do { unlink($tmp); return 0; };
    chmod(0600, $tmp);
    unless (rename($tmp, $CRED_FILE)) {
        unlink($tmp);
        logmsg('cred', "cannot rename $tmp to $CRED_FILE: $!");
        return 0;
    }
    chmod(0600, $CRED_FILE);
    return 1;
}

sub default_state {
    return {
        cooldown_until  => 0,
        next_attempt_at => 0,
        fail_count      => 0,
        last_success    => 0,
        last_attempt    => 0,
        last_error      => '',
        cred_sig        => '',
    };
}

sub load_state {
    my $st = default_state();
    return $st unless -f $STATE_FILE;
    open(my $fh, '<', $STATE_FILE) or return $st;
    local $/;
    my $data = <$fh>;
    close($fh);
    my $x = eval { decode_json($data) };
    return $st unless ref($x) eq 'HASH';
    for my $k (keys %$st) {
        $st->{$k} = $x->{$k} if exists $x->{$k};
    }
    return $st;
}

sub save_state {
    my ($st) = @_;
    ensure_dir();
    my $tmp = "$STATE_FILE.tmp.$$";
    sysopen(my $fh, $tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600) or return 0;
    print $fh encode_json($st);
    close($fh);
    chmod(0600, $tmp);
    rename($tmp, $STATE_FILE) or do { unlink($tmp); return 0; };
    chmod(0600, $STATE_FILE);
    return 1;
}

sub reset_state {
    my ($st) = @_;
    $st->{cooldown_until}  = 0;
    $st->{next_attempt_at} = 0;
    $st->{fail_count}      = 0;
    $st->{last_error}      = '';
    $st->{cred_sig}        = '';
}

sub url_encode {
    my ($s) = @_;
    $s = '' unless defined $s;
    $s =~ s/([^A-Za-z0-9_.~-])/sprintf('%%%02X', ord($1))/ge;
    return $s;
}

sub percent_decode {
    my ($s) = @_;
    $s = '' unless defined $s;
    $s =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/eg;
    return $s;
}

sub form_decode {
    my ($s) = @_;
    $s = '' unless defined $s;
    $s =~ tr/+/ /;
    return percent_decode($s);
}

sub parse_form {
    my ($body) = @_;
    my %out;
    $body = '' unless defined $body;
    for my $pair (split(/&/, $body)) {
        next unless length($pair);
        my ($k, $v) = split(/=/, $pair, 2);
        $k = form_decode($k);
        $v = form_decode(defined $v ? $v : '');
        if (!exists $out{$k} || length($v) || !length($out{$k})) {
            $out{$k} = $v;
        }
    }
    return \%out;
}

sub html_unescape {
    my ($s) = @_;
    $s = '' unless defined $s;
    $s =~ s/&#x([0-9A-Fa-f]+);/chr(hex($1))/ge;
    $s =~ s/&#([0-9]+);/chr($1)/ge;
    $s =~ s/&quot;/"/g;
    $s =~ s/&#39;/'/g;
    $s =~ s/&lt;/</g;
    $s =~ s/&gt;/>/g;
    $s =~ s/&amp;/&/g;
    return $s;
}

sub parse_attrs {
    my ($s) = @_;
    my %a;
    while ($s =~ /([A-Za-z_:][-A-Za-z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/g) {
        my $k = lc($1);
        my $v = defined($2) ? $2 : defined($3) ? $3 : $4;
        $a{$k} = html_unescape($v);
    }
    return \%a;
}

sub decode_portal_payload {
    my ($body) = @_;
    return undef unless defined $body;
    $body =~ s/^\s+|\s+$//g;
    return undef unless length($body);
    my $decoded = decode_base64($body);
    my $s = percent_decode($decoded);
    my $json = eval { decode_json($s) };
    if (ref($json) ne 'HASH') {
        $json = eval { decode_json($body) };
    }
    return ref($json) eq 'HASH' ? $json : undef;
}

sub extract_http_response {
    my ($bref, $eof) = @_;
    my $buf = $$bref;
    my $he = index($buf, "\r\n\r\n");
    return undef if $he < 0;
    my $head = substr($buf, 0, $he);
    my @lines = split(/\r\n/, $head);
    my $status_line = shift(@lines);
    my ($status) = $status_line =~ m{^HTTP/\d\.\d\s+(\d{3})};
    return undef unless defined $status;
    my %hdr;
    for my $l (@lines) {
        if ($l =~ /^([^:]+):\s*(.*)$/) {
            $hdr{lc($1)} = $2;
        }
    }
    my $bstart = $he + 4;
    my ($body, $end);
    if (($hdr{'transfer-encoding'} // '') =~ /chunked/i) {
        my $p = $bstart;
        $body = '';
        while (1) {
            my $crlf = index($buf, "\r\n", $p);
            return undef if $crlf < 0;
            my $line = substr($buf, $p, $crlf - $p);
            my ($hex) = $line =~ /^\s*([0-9A-Fa-f]+)/;
            return undef unless defined $hex;
            my $len = hex($hex);
            $p = $crlf + 2;
            if ($len == 0) {
                while (1) {
                    my $e = index($buf, "\r\n", $p);
                    return undef if $e < 0;
                    if ($e == $p) { $p += 2; last; }
                    $p = $e + 2;
                }
                last;
            }
            return undef if length($buf) < $p + $len + 2;
            $body .= substr($buf, $p, $len);
            $p += $len;
            return undef unless substr($buf, $p, 2) eq "\r\n";
            $p += 2;
        }
        $end = $p;
    } elsif (defined $hdr{'content-length'} && $hdr{'content-length'} =~ /^\d+$/) {
        my $cl = $hdr{'content-length'};
        return undef if length($buf) < $bstart + $cl;
        $body = substr($buf, $bstart, $cl);
        $end = $bstart + $cl;
    } elsif ($status == 204 || $status == 304 || $status =~ /^1\d\d$/) {
        $body = '';
        $end = $bstart;
    } elsif ($eof) {
        $body = substr($buf, $bstart);
        $end = length($buf);
    } else {
        return undef;
    }
    my $encoding = lc($hdr{'content-encoding'} // '');
    if ($encoding =~ /gzip/ && length($body)) {
        my $out;
        if (gunzip(\$body => \$out)) {
            $body = $out;
        }
    }
    return {
        status  => $status,
        headers => \%hdr,
        body    => $body,
        consumed => $end,
    };
}

sub http_run {
    my (%a) = @_;
    my $host    = $a{host};
    my $port    = $a{port};
    my $method  = $a{method} || 'GET';
    my $path    = $a{path} || '/';
    my $timeout = $a{timeout} || 8;
    my $headers = $a{headers} || {};
    my $body    = defined $a{body} ? $a{body} : '';
    my $sock = IO::Socket::INET->new(
        PeerHost => $host,
        PeerPort => $port,
        Proto    => 'tcp',
        Timeout  => $timeout,
    );
    return (undef, "connect $host:$port failed: $!") unless $sock;
    binmode($sock);
    my %h = %$headers;
    $h{Host} ||= ($port == 80 ? $host : "$host:$port");
    $h{Connection} ||= 'close';
    if ($method eq 'POST' && !defined $h{'Content-Length'}) {
        $h{'Content-Length'} = length($body);
    }
    my $req = "$method $path HTTP/1.1\r\n";
    for my $k (keys %h) {
        $req .= "$k: $h{$k}\r\n";
    }
    $req .= "\r\n" . $body;
    my $off = 0;
    my $total = length($req);
    while ($off < $total) {
        my $w = syswrite($sock, $req, $total - $off, $off);
        if (!defined $w) {
            close($sock);
            return (undef, "write failed: $!");
        }
        $off += $w;
    }
    my $sel = IO::Select->new($sock);
    my $buf = '';
    my $deadline = time() + $timeout;
    my $err;
    my $eof = 0;
    while (1) {
        my $rem = $deadline - time();
        if ($rem <= 0) { $err = 'timeout'; last; }
        my @ready = $sel->can_read($rem > 0.5 ? 0.5 : $rem);
        next unless @ready;
        my $chunk = '';
        my $n = sysread($sock, $chunk, 65536);
        if (!defined $n) {
            next if $!{EINTR};
            $err = "read failed: $!";
            last;
        }
        if ($n == 0) { $eof = 1; last; }
        $buf .= $chunk;
        if (length($buf) > 2 * 1024 * 1024) { last; }
        my $r = extract_http_response(\$buf, 0);
        last if $r;
    }
    close($sock);
    my $resp = extract_http_response(\$buf, $eof ? 1 : 0);
    if (!$resp && length($buf)) {
        $resp = extract_http_response(\$buf, 1);
    }
    return (undef, $err || 'incomplete HTTP response') unless $resp;
    return ($resp, undef);
}

sub check_net_state {
    my $ua = 'Mozilla/5.0 (X11; Linux aarch64) PenPortal/1.1';
    my ($r, $err) = http_run(
        host    => $PROBE_HOST,
        port    => $PROBE_PORT,
        method  => 'GET',
        path    => '/generate_204',
        timeout => 6,
        headers => { 'User-Agent' => $ua, 'Accept' => '*/*' },
    );
    if ($r) {
        my $st = $r->{status};
        if ($st == 204) {
            return ('online', 204, 'HTTP 204');
        }
        my $loc = $r->{headers}{location} // '';
        if ($loc =~ m{(?:^|//|/)172\.16\.27\.67(?::\d+)?/|(?:^|/)portal(?:/|$)}i) {
            return ('portal', $st, "HTTP $st redirect to " . clean_log($loc));
        }
        if ($st == 200) {
            my $body = substr(($r->{body} // ''), 0, 8192);
            if ($body =~ /(172\.16\.27\.67|phLogin|pcLogin|portal\/pws|\/portal\/)/i) {
                return ('portal', 200, 'HTTP 200 portal page');
            }
        }
    }
    my ($r2, $err2) = http_run(
        host    => 'www.baidu.com',
        port    => 80,
        method  => 'GET',
        path    => '/',
        timeout => 5,
        headers => { 'User-Agent' => $ua, 'Accept' => '*/*' },
    );
    if ($r2) {
        my $st = $r2->{status};
        my $loc = $r2->{headers}{location} // '';
        if ($st == 200) {
            my $body = substr(($r2->{body} // ''), 0, 8192);
            if ($body =~ /(172\.16\.27\.67|phLogin|pcLogin|portal\/pws|\/portal\/)/i) {
                return ('portal', 200, 'baidu response is portal page');
            }
            return ('online', 200, 'baidu HTTP 200');
        }
        if ($st >= 300 && $st < 400 && $loc =~ /(172\.16\.27\.67|portal|login)/i) {
            return ('portal', $st, 'baidu redirect ' . clean_log($loc));
        }
    }
    if ($r) {
        my $st = $r->{status};
        my $loc = $r->{headers}{location} // '';
        if ($st >= 300 && $st < 400 && length($loc)) {
            return ('portal', $st, "HTTP $st redirect to " . clean_log($loc));
        }
        if ($st == 200) {
            return ('portal', 200, 'unexpected HTTP 200 from generate_204');
        }
    }
    return ('offline', 0, clean_log($err // $err2 // 'probe failed'));
}

sub get_ssid {
    my $out = '';
    if (open(my $fh, '-|', '/sbin/iwgetid', '-r')) {
        local $/;
        $out = <$fh>;
        close($fh);
    }
    $out = '' unless defined $out;
    $out =~ s/^\s+|\s+$//g;
    return $out if length($out);
    if (open(my $fh, '-|', '/sbin/wpa_cli', '-i', $IFACE, 'status')) {
        while (my $l = <$fh>) {
            if ($l =~ /^ssid=(.*)$/) {
                my $s = $1;
                $s =~ s/\r?\n$//;
                close($fh);
                return $s if length($s);
            }
        }
        close($fh);
    }
    return undef;
}

sub fetch_portal_form {
    my $ua = 'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Mobile Safari/537.36';
    my $path = '/portal/customPage/phLogin.jsp?ssid=' . url_encode($PORTAL_SSID);
    my %hdrs = (
        Host       => "$PORTAL_HOST:$PORTAL_PORT",
        'User-Agent' => $ua,
        Accept     => 'text/html,application/xhtml+xml,*/*;q=0.8',
    );
    my ($resp, $err) = http_run(
        host => $PORTAL_HOST, port => $PORTAL_PORT,
        method => 'GET', path => $path, timeout => 8, headers => \%hdrs,
    );
    for (1 .. 2) {
        last unless $resp;
        my $st = $resp->{status};
        last unless $st == 301 || $st == 302 || $st == 303 || $st == 307;
        my $loc = $resp->{headers}{location} // '';
        last unless length($loc);
        my $p = $loc;
        if ($p =~ m{^https?://[^/]+(/.*)$}) { $p = $1; }
        elsif ($p !~ m{^/}) { $p = "/$p"; }
        ($resp, $err) = http_run(
            host => $PORTAL_HOST, port => $PORTAL_PORT,
            method => 'GET', path => $p, timeout => 8, headers => \%hdrs,
        );
    }
    return (undef, 'no response: ' . ($err // 'unknown')) unless $resp;
    return (undef, 'HTTP ' . $resp->{status}) unless $resp->{status} == 200;
    my $html = $resp->{body} // '';
    $html =~ s/<!--.*?-->//gs;
    my $form;
    if ($html =~ m{<form\b[^>]*\bid\s*=\s*["']?form1["']?[^>]*>(.*?)</form>}si) {
        $form = $1;
    } elsif ($html =~ m{<form\b[^>]*>(.*?)</form>}si) {
        $form = $1;
    } else {
        return (undef, 'login form not found');
    }
    $form =~ s/<script\b.*?<\/script>//gsi;
    my @fields;
    while ($form =~ m{<(input|select|textarea)\b([^>]*)>}gsi) {
        my $tag = lc($1);
        my $attrstr = $2;
        my $attrs = parse_attrs($attrstr);
        my $name = $attrs->{name};
        next unless defined $name && length($name);
        if ($tag eq 'input') {
            my $type = lc($attrs->{type} // 'text');
            next if $type =~ /^(?:button|submit|reset|image|file)$/;
            if ($type =~ /^(?:checkbox|radio)$/) {
                next unless $attrstr =~ /\bchecked\b/i;
            }
            push @fields, [$name, $attrs->{value} // ''];
        } elsif ($tag eq 'select') {
            # No select is needed by the RDFZ_Web login form; ignore safely.
            next;
        }
    }
    my $ssid_ok = 0;
    for my $f (@fields) {
        if ($f->[0] eq 'wlanssid' && $f->[1] eq $PORTAL_SSID) { $ssid_ok = 1; }
    }
    return (undef, "login form is not for SSID $PORTAL_SSID") unless $ssid_ok;
    return (\@fields, undef);
}

sub submit_login {
    my ($fields) = @_;
    my $body = join('&', map { url_encode($_->[0]) . '=' . url_encode($_->[1]) } @$fields);
    my $path = '/portal/pws?t=li&ifEmailAuth=false';
    my $ua = 'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Mobile Safari/537.36';
    my ($resp, $err) = http_run(
        host => $PORTAL_HOST, port => $PORTAL_PORT,
        method => 'POST', path => $path, timeout => 10, body => $body,
        headers => {
            Host           => "$PORTAL_HOST:$PORTAL_PORT",
            'User-Agent'   => $ua,
            'Content-Type' => 'application/x-www-form-urlencoded',
            'Accept'       => '*/*',
            'X-Requested-With' => 'XMLHttpRequest',
            'Origin'       => "http://$PORTAL_HOST:$PORTAL_PORT",
            'Referer'      => "http://$PORTAL_HOST:$PORTAL_PORT/portal/customPage/phLogin.jsp?ssid=" . url_encode($PORTAL_SSID),
        },
    );
    return (undef, 'no response: ' . ($err // 'unknown')) unless $resp;
    return (undef, 'HTTP ' . $resp->{status}) unless $resp->{status} == 200;
    my $json = decode_portal_payload($resp->{body});
    return (undef, 'unparseable portal response (' . length($resp->{body} // '') . ' bytes)')
        unless $json;
    return ($json, undef);
}

sub portal_error_info {
    my ($json) = @_;
    return ('', '') unless ref($json) eq 'HASH';
    my $ec_key = $json->{e_c};
    my $ed_key = $json->{e_d};
    my $code = (defined $ec_key && !ref($ec_key) && defined $json->{$ec_key}) ? $json->{$ec_key} : '';
    my $msg  = (defined $ed_key && !ref($ed_key) && defined $json->{$ed_key}) ? $json->{$ed_key} : '';
    return ("$code", "$msg");
}

sub seq_diff {
    my ($a, $b) = @_;
    my $d = ($a - $b) & 0xFFFFFFFF;
    $d -= 4294967296 if $d >= 2147483648;
    return $d;
}

sub stream_feed {
    my ($st, $seq, $payload) = @_;
    return unless defined $payload && length($payload);
    $seq &= 0xFFFFFFFF;
    if (!defined $st->{next}) {
        $st->{next} = ($seq + length($payload)) & 0xFFFFFFFF;
        $st->{buf} .= $payload;
        return 1;
    }
    push @{$st->{pending}}, [$seq, $payload];
    while (1) {
        my $did = 0;
        my @keep;
        for my $seg (@{$st->{pending}}) {
            my ($s, $p) = @$seg;
            $s &= 0xFFFFFFFF;
            my $d = seq_diff($s, $st->{next});
            if ($d <= 0) {
                my $take = -$d;
                if ($take < length($p)) {
                    my $tail = substr($p, $take);
                    if (length($tail)) {
                        $st->{buf} .= $tail;
                        $st->{next} = ($st->{next} + length($tail)) & 0xFFFFFFFF;
                    }
                }
                $did = 1;
            } else {
                push @keep, $seg;
            }
        }
        $st->{pending} = \@keep;
        last unless $did;
    }
    return 1;
}

sub parse_client_requests {
    my ($c) = @_;
    while (1) {
        my $buf = $c->{out}{buf};
        my $he = index($buf, "\r\n\r\n");
        last if $he < 0;
        my $head = substr($buf, 0, $he);
        my ($method, $path) = $head =~ /^([A-Z]+)\s+(\S+)\s+HTTP\//;
        if (!defined $method) {
            $c->{out}{buf} = substr($buf, $he + 4);
            next;
        }
        my %hdr;
        for my $line (split(/\r\n/, $head)) {
            if ($line =~ /^([^:]+):\s*(.*)$/) {
                $hdr{lc($1)} = $2;
            }
        }
        my $cl = $hdr{'content-length'} // 0;
        $cl = 0 unless $cl =~ /^\d+$/;
        my $total = $he + 4 + $cl;
        last if length($buf) < $total;
        my $body = substr($buf, $he + 4, $cl);
        $c->{out}{buf} = substr($buf, $total);
        my $entry = { is_login => 0 };
        if ($method eq 'POST' && $path =~ m{/portal/pws\?} && $path =~ /[?&]t=li(?:&|$)/) {
            my $form = parse_form($body);
            my $user = $form->{userName};
            my $pb64 = $form->{userPwd};
            if (defined $user && length($user) && defined $pb64 && length($pb64)) {
                $pb64 =~ s/\s+//g;
                my $pass = decode_base64($pb64);
                if (length($pass)) {
                    $entry = { is_login => 1, username => $user, password => $pass };
                }
            }
        }
        push @{$c->{pending}}, $entry;
        shift @{$c->{pending}} if @{$c->{pending}} > 64;
    }
}

sub parse_server_responses {
    my ($c) = @_;
    while (1) {
        my $bref = \$c->{in}{buf};
        my $r = extract_http_response($bref, 0);
        last unless $r;
        my $consumed = delete $r->{consumed};
        $$bref = substr($$bref, $consumed);
        my $req = shift @{$c->{pending}};
        next unless $req && $req->{is_login};
        my $json = decode_portal_payload($r->{body});
        next unless $json && defined $json->{errorNumber} && "$json->{errorNumber}" eq '1';
        my $changed = save_credentials($req->{username}, $req->{password}, 'captured');
        if ($changed) {
            logmsg('sniff', "captured credentials for user '" . clean_log($req->{username}) . "' from successful portal login");
        }
    }
}

sub handle_packet {
    my ($pkt) = @_;
    return unless defined $pkt && length($pkt) >= 14;
    my $off = 12;
    my $et = unpack('n', substr($pkt, $off, 2));
    $off += 2;
    while ($et == 0x8100 && length($pkt) >= $off + 4) {
        $et = unpack('n', substr($pkt, $off + 2, 2));
        $off += 4;
    }
    return unless $et == 0x0800;
    my $ip = substr($pkt, $off);
    return if length($ip) < 20;
    my $vihl = ord(substr($ip, 0, 1));
    return unless ($vihl >> 4) == 4;
    my $ihl = ($vihl & 0x0f) * 4;
    return if $ihl < 20 || length($ip) < $ihl;
    my $tot = unpack('n', substr($ip, 2, 2));
    $tot = length($ip) if $tot > length($ip);
    return unless ord(substr($ip, 9, 1)) == 6;
    my $src = substr($ip, 12, 4);
    my $dst = substr($ip, 16, 4);
    return unless $src eq $SNIFF_PORTAL_ADDR || $dst eq $SNIFF_PORTAL_ADDR;
    return if $tot < $ihl + 20;
    my $tcp = substr($ip, $ihl, $tot - $ihl);
    my $sport = unpack('n', substr($tcp, 0, 2));
    my $dport = unpack('n', substr($tcp, 2, 2));
    my ($outbound, $client_port, $client_addr);
    if ($dst eq $SNIFF_PORTAL_ADDR && $dport == $SNIFF_PORTAL_PORT) {
        $outbound = 1; $client_port = $sport; $client_addr = $src;
    } elsif ($src eq $SNIFF_PORTAL_ADDR && $sport == $SNIFF_PORTAL_PORT) {
        $outbound = 0; $client_port = $dport; $client_addr = $dst;
    } else {
        return;
    }
    my $seq = unpack('N', substr($tcp, 4, 4));
    my $doff = (ord(substr($tcp, 12, 1)) >> 4) * 4;
    return if $doff < 20 || length($tcp) < $doff;
    my $payload = substr($tcp, $doff);
    my $key = unpack('H*', $client_addr) . ':' . $client_port;
    my $conn = $sniff_conns{$key};
    if (!$conn) {
        return unless $outbound && length($payload);
        $conn = $sniff_conns{$key} = {
            out     => { buf => '', pending => [] },
            in      => { buf => '', pending => [] },
            pending => [],
            last    => time(),
        };
    }
    $conn->{last} = time();
    if ($outbound) {
        stream_feed($conn->{out}, $seq, $payload) if length($payload);
        parse_client_requests($conn);
    } else {
        stream_feed($conn->{in}, $seq, $payload) if length($payload);
        parse_server_responses($conn);
    }
}

sub sniffer_loop {
    my $parent_pid = getppid();
    $0 = 'portal_auto_sniffer';
    my $sock;
    if (!socket($sock, 17, 3, 0x0300)) {
        logmsg('sniff', "socket(AF_PACKET) failed: $!");
        return;
    }
    my $flags = fcntl($sock, F_GETFL, 0);
    fcntl($sock, F_SETFL, $flags | O_NONBLOCK) if defined $flags;
    my $addr = inet_aton($PORTAL_HOST);
    if (!defined $addr || length($addr) != 4) {
        logmsg('sniff', "cannot resolve portal host $PORTAL_HOST");
        return;
    }
    $SNIFF_PORTAL_ADDR = $addr;
    $SNIFF_PORTAL_PORT = $PORTAL_PORT;
    my $sel = IO::Select->new($sock);
    logmsg('sniff', "listening for portal POST /portal/pws?t=li for $PORTAL_HOST:$PORTAL_PORT");
    my $last_cleanup = time();
    while (1) {
        last if getppid() != $parent_pid;
        my @ready = $sel->can_read(1.0);
        if (@ready) {
            for (1 .. 128) {
                my $pkt;
                my $peer = recv($sock, $pkt, 65535, 0);
                last unless defined $peer && defined $pkt;
                eval { handle_packet($pkt); };
            }
        }
        my $now = time();
        if ($now - $last_cleanup >= 10) {
            $last_cleanup = $now;
            for my $k (keys %sniff_conns) {
                delete $sniff_conns{$k} if $now - ($sniff_conns{$k}{last} // 0) > 180;
            }
            if (keys(%sniff_conns) > 256) {
                my @k = sort { ($sniff_conns{$a}{last} // 0) <=> ($sniff_conns{$b}{last} // 0) } keys %sniff_conns;
                my $drop = @k - 128;
                delete $sniff_conns{$k[$_]} for 0 .. $drop - 1;
            }
        }
    }
}

sub run_poll_cycle {
    my ($state) = @_;
    ensure_dir();
    my $creds = load_credentials();
    my $sig = credentials_signature($creds);
    if ($creds && defined $state->{cred_sig} && length($state->{cred_sig}) && $state->{cred_sig} ne $sig) {
        logmsg('poll', 'credentials changed; clearing previous login failure/cooldown state');
        $state->{cooldown_until}  = 0;
        $state->{next_attempt_at} = 0;
        $state->{fail_count}      = 0;
        $state->{last_error}      = '';
    }
    if ($creds) { $state->{cred_sig} = $sig; }

    my ($net, $status, $detail) = check_net_state();
    if ($net eq 'online') {
        if ($last_net_state ne 'online') {
            logmsg('poll', "network online (HTTP $status)");
        }
        $last_net_state = 'online';
        $waiting_creds_logged = 0;
        return;
    }
    if ($net eq 'offline') {
        if ($last_net_state ne 'offline') {
            logmsg('poll', "network not reachable: $detail");
        }
        $last_net_state = 'offline';
        return;
    }

    if ($last_net_state ne 'portal') {
        logmsg('poll', "portal authentication required: $detail");
    }
    $last_net_state = 'portal';

    if (!$creds) {
        unless ($waiting_creds_logged) {
            logmsg('poll', 'no stored portal credentials yet; waiting for a successful manual login to capture them');
            $waiting_creds_logged = 1;
        }
        return;
    }
    $waiting_creds_logged = 0;

    if ($REQUIRE_SSID) {
        my $ssid = get_ssid();
        if (!defined $ssid || $ssid ne $PORTAL_SSID) {
            my $shown = defined $ssid ? $ssid : 'unknown';
            if (!defined $last_ssid_skip || $last_ssid_skip ne $shown) {
                logmsg('poll', "not logging in: current SSID is '$shown', expected '$PORTAL_SSID'");
                $last_ssid_skip = $shown;
            }
            return;
        }
        $last_ssid_skip = undef;
    }

    my $now = time();
    my $not_before = $state->{cooldown_until} > $state->{next_attempt_at}
        ? $state->{cooldown_until} : $state->{next_attempt_at};
    if ($not_before > $now) {
        return;
    }

    $state->{last_attempt} = $now;
    logmsg('poll', "attempting portal auto-login as '" . clean_log($creds->{username}) . "'");
    my ($fields, $ferr) = fetch_portal_form();
    if (!$fields) {
        $state->{last_error} = "portal form fetch failed: $ferr";
        $state->{next_attempt_at} = $now + 60;
        save_state($state);
        logmsg('poll', "auto-login skipped: " . clean_log($ferr));
        return;
    }
    my $pwd_b64 = encode_base64($creds->{password}, '');
    for my $f (@$fields) {
        if ($f->[0] eq 'userName') { $f->[1] = $creds->{username}; }
        elsif ($f->[0] eq 'userPwd') { $f->[1] = $pwd_b64; }
    }
    my ($json, $perr) = submit_login($fields);
    if (!$json) {
        $state->{fail_count}++;
        $state->{last_error} = "portal login request failed: $perr";
        $state->{next_attempt_at} = $now + 60;
        save_state($state);
        logmsg('poll', "auto-login request failed: " . clean_log($perr));
        return;
    }
    my $errnum = defined $json->{errorNumber} ? $json->{errorNumber} : '';
    if ("$errnum" eq '1') {
        $state->{fail_count}      = 0;
        $state->{cooldown_until}  = 0;
        $state->{next_attempt_at} = 0;
        $state->{last_success}    = $now;
        $state->{last_error}      = '';
        $state->{cred_sig}        = $sig;
        save_state($state);
        logmsg('poll', "auto-login succeeded as '" . clean_log($creds->{username}) . "'");
        sleep(1.5);
        my ($vnet, $vstatus, $vdetail) = check_net_state();
        if ($vnet eq 'online') {
            logmsg('poll', "verified online after auto-login (HTTP $vstatus)");
            $last_net_state = 'online';
        } else {
            logmsg('poll', "auto-login reported success but probe still says $vnet: $vdetail");
            $state->{next_attempt_at} = time() + 60;
            $state->{last_error} = 'post-login probe: ' . clean_log($vdetail);
            save_state($state);
        }
        return;
    }
    my ($code, $msg) = portal_error_info($json);
    $msg = clean_log($msg);
    $code = clean_log($code);
    $state->{last_error} = "errorNumber=$errnum code=$code msg=$msg";
    $state->{fail_count}++;
    my $cred_rejected = ($code eq '63032' || "$errnum" eq '63032');
    if ($cred_rejected) {
        $state->{cooldown_until}  = $now + $COOLDOWN_CRED_REJECT;
        $state->{next_attempt_at} = $state->{cooldown_until};
        $state->{cred_sig}        = $sig;
        save_state($state);
        logmsg('poll', "auto-login rejected (code $code); stored credentials may be invalid. Pausing for 12 hours; update credentials or complete a successful manual login to resume");
    } else {
        my $pow = $state->{fail_count} > 4 ? 4 : $state->{fail_count};
        my $delay = 60 * (2 ** ($pow - 1));
        $delay = 900 if $delay > 900;
        $state->{next_attempt_at} = $now + $delay;
        save_state($state);
        logmsg('poll', "auto-login failed: errorNumber=$errnum code=$code msg=$msg (next retry in ${delay}s)");
    }
}

sub acquire_lock {
    ensure_dir();
    sysopen(my $fh, $LOCK_FILE, O_RDWR | O_CREAT, 0600)
        or return undef;
    unless (flock($fh, LOCK_EX | LOCK_NB)) {
        close($fh);
        return undef;
    }
    if (open(my $pf, '>', $PID_FILE)) {
        print $pf "$$\n";
        close($pf);
        chmod(0600, $PID_FILE);
    }
    return $fh;
}

sub main_daemon {
    ensure_dir();
    my $lock_fh = acquire_lock();
    unless ($lock_fh) {
        return 0;
    }
    if (-f $LOG_FILE && -s $LOG_FILE > 1024 * 1024) {
        rename($LOG_FILE, $LOG_FILE . '.1');
    }
    logmsg('daemon', "started (portal=$PORTAL_HOST:$PORTAL_PORT ssid=$PORTAL_SSID probe=$PROBE_HOST:$PROBE_PORT poll=${POLL_INTERVAL}s sniffer=$ENABLE_SNIFFER require_ssid=$REQUIRE_SSID)");
    my $stop = 0;
    $SIG{TERM} = $SIG{INT} = sub { $stop = 1; };
    $SIG{PIPE} = 'IGNORE';
    my $child_pid;
    my $start_sniffer = sub {
        return unless $ENABLE_SNIFFER;
        my $pid = fork();
        if (!defined $pid) {
            logmsg('daemon', "fork sniffer failed: $!");
            return;
        }
        if ($pid == 0) {
            $SIG{TERM} = $SIG{INT} = 'DEFAULT';
            sniffer_loop();
            exit(0);
        }
        $child_pid = $pid;
        logmsg('daemon', "sniffer started pid=$pid");
    };
    $start_sniffer->();
    my $offline_since = 0;
    while (!$stop) {
        if ($ENABLE_SNIFFER && $child_pid) {
            my $w = waitpid($child_pid, WNOHANG);
            if ($w == $child_pid) {
                logmsg('daemon', 'sniffer exited; restarting');
                $child_pid = undef;
            }
        }
        if ($ENABLE_SNIFFER && !$child_pid) {
            $start_sniffer->();
        }
        eval {
            my $state = load_state();
            run_poll_cycle($state);
        };
        if ($@) {
            logmsg('daemon', 'poll cycle error: ' . clean_log($@));
        }
        # At boot/wake the first probe can run before DHCP finishes, and the
        # interface may become usable a second later.  Retry quickly while
        # offline so portal authentication happens before the user's first
        # browser/app request can be redirected to the login page; fall back
        # to a slower cadence if the network stays down.
        my $interval = $POLL_INTERVAL;
        if ($last_net_state eq 'offline') {
            $offline_since ||= time();
            $interval = ((time() - $offline_since) < $OFFLINE_FAST_WINDOW)
                ? $OFFLINE_POLL_FAST : $OFFLINE_POLL_SLOW;
        } else {
            $offline_since = 0;
        }
        my $end = time() + $interval;
        while (!$stop && time() < $end) {
            sleep(0.2);
            if ($ENABLE_SNIFFER && $child_pid) {
                my $w = waitpid($child_pid, WNOHANG);
                if ($w == $child_pid) {
                    logmsg('daemon', 'sniffer exited unexpectedly; will restart');
                    $child_pid = undef;
                    last;
                }
            }
        }
    }
    if ($child_pid) {
        kill('TERM', $child_pid);
        waitpid($child_pid, 0);
    }
    unlink($PID_FILE);
    logmsg('daemon', 'stopped');
    return 0;
}

sub cmd_status {
    my $pid = '';
    if (open(my $fh, '<', $PID_FILE)) {
        $pid = <$fh>;
        close($fh);
        $pid =~ s/\s+//g;
    }
    my $running = ($pid =~ /^\d+$/ && kill(0, $pid)) ? 'yes' : 'no';
    print "daemon_running=$running pid=" . ($pid || '-') . "\n";
    my $creds = load_credentials();
    if ($creds) {
        printf "credentials=present user=%s file=%s mode=%04o\n",
            $creds->{username}, $CRED_FILE, (stat($CRED_FILE))[2] & 07777;
    } else {
        print "credentials=missing file=$CRED_FILE\n";
    }
    my $st = load_state();
    my $now = time();
    my $fmt = sub { my ($t) = @_; return ($t && $t > 0) ? strftime('%Y-%m-%d %H:%M:%S', localtime($t)) : '-'; };
    print "last_success=" . $fmt->($st->{last_success})
        . " last_attempt=" . $fmt->($st->{last_attempt})
        . " fail_count=$st->{fail_count}\n";
    if ($st->{cooldown_until} > $now) {
        print "cooldown_until=" . $fmt->($st->{cooldown_until})
            . " remaining=" . int($st->{cooldown_until} - $now) . "s\n";
    } elsif ($st->{next_attempt_at} > $now) {
        print "next_attempt_at=" . $fmt->($st->{next_attempt_at})
            . " remaining=" . int($st->{next_attempt_at} - $now) . "s\n";
    }
    print "last_error=" . ($st->{last_error} || '') . "\n";
    return 0;
}

sub usage {
    print <<'EOF';
Usage: portal_auto.pl <command>
  daemon                 run persistent watcher (captures creds + auto login)
  once                   run one poll/login cycle
  probe                  print network probe result
  set-cred USER PASS     store credentials (PASS '-' reads one line from stdin)
  status                 show daemon and saved state
EOF
}

sub main {
    my @args = @ARGV;
    my $cmd = shift(@args) // 'daemon';
    if ($cmd eq 'daemon') {
        return main_daemon();
    } elsif ($cmd eq 'once') {
        ensure_dir();
        my $state = load_state();
        run_poll_cycle($state);
        return 0;
    } elsif ($cmd eq 'probe') {
        my ($net, $status, $detail) = check_net_state();
        print "$net status=$status detail=$detail\n";
        return $net eq 'online' ? 0 : 1;
    } elsif ($cmd eq 'set-cred') {
        my $user = shift(@args);
        my $pass = shift(@args);
        if (!defined $pass) {
            print STDERR "set-cred requires USER and PASS (use - to read password from stdin)\n";
            return 2;
        }
        if ($pass eq '-') {
            my $line = <STDIN>;
            $line = '' unless defined $line;
            $line =~ s/\r?\n$//;
            $pass = $line;
        }
        if (!defined $user || !length($user) || !defined $pass || !length($pass)) {
            print STDERR "empty username or password\n";
            return 2;
        }
        save_credentials($user, $pass, 'manual');
        my $st = load_state();
        reset_state($st);
        $st->{cred_sig} = credentials_signature(load_credentials());
        save_state($st);
        print "stored credentials for user '$user' in $CRED_FILE (mode 600); cooldown cleared\n";
        return 0;
    } elsif ($cmd eq 'status') {
        return cmd_status();
    } elsif ($cmd eq 'help' || $cmd eq '--help' || $cmd eq '-h') {
        usage();
        return 0;
    }
    usage();
    return 2;
}

exit(main()) unless $ENV{PORTAL_AUTO_LIB};
