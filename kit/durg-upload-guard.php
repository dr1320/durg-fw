<?php
// KIT_VERSION="2026-11-16.46"
/*
 * DURG-FW upload and request guard (installed as OPNsense\Durg\UploadGuard).
 *
 * One set of rules for every way data enters the GUI, so the web pages and the
 * API cannot disagree:
 *   - legacy web pages with a file field (configuration restore, NTP leap
 *     file, logo) call uploadError() / nameError() for the file they receive;
 *   - every API call (the MVC pages use the same API, so this is also the web
 *     side of every grid import, template upload and certificate import) goes
 *     through apiRequestError() from ApiControllerBase::beforeExecuteRoute.
 *
 * File names : one name, no path, no control or bidirectional-override
 *              characters, no leading dot, no trailing dot or space, at most
 *              255 bytes, valid UTF-8; no executable extension anywhere in the
 *              name (x.php.png and x.png.php are both refused); the last
 *              extension from the allow-list of the surface; "strict" means
 *              exactly one extension.
 * Content    : not empty or blank, size cap, no NUL byte, valid UTF-8 for text,
 *              no PHP open tag, <script, <!DOCTYPE or <!ENTITY where markup is
 *              not expected, magic bytes for ZIP / PEM / XML.
 * ZIP        : base64 alphabet only, local-header magic, one end-of-directory
 *              record, no ZIP64, no encryption, only stored/deflated entries,
 *              entry count, declared unpacked size and compression-ratio caps
 *              (zip bomb), no absolute path, no "..", no backslash, no drive
 *              letter, no symlink, no duplicate name, every file name checked
 *              as above against the surface's allow-list.
 * API body   : size cap, no NUL byte (raw or \u0000), valid UTF-8, a JSON body
 *              must be an object or array (not null or a scalar), no empty
 *              payload on set/add/import/upload calls, field rules per route.
 * Every check is fail-closed and returns a message, or null when the input is
 * accepted.
 */

namespace OPNsense\Durg;

class UploadGuard
{
    const MAX_BODY = 33554432;          /* 32 MB: largest API body accepted */
    const MAX_PEM = 1048576;            /* 1 MB: certificates, keys, CRLs */
    const MAX_ZIP = 16777216;           /* 16 MB: template archive (decoded) */
    const ZIP_MAX_ENTRIES = 2000;
    const ZIP_MAX_UNPACKED = 104857600; /* 100 MB declared total */
    const ZIP_MAX_RATIO = 200;          /* per entry, unpacked : packed */
    const MAX_DEPTH = 32;

    /* never accepted anywhere in a file name (first, middle or last part) */
    const EXEC_EXT = [
        'php', 'php3', 'php4', 'php5', 'php7', 'php8', 'pht', 'phtm', 'phtml', 'phps', 'phar', 'inc',
        'cgi', 'fcgi', 'pl', 'pm', 'py', 'pyc', 'pyo', 'rb', 'lua', 'tcl',
        'sh', 'bash', 'csh', 'ksh', 'tcsh', 'zsh', 'command',
        'exe', 'dll', 'so', 'dylib', 'bin', 'elf', 'com', 'bat', 'cmd', 'ps1', 'vbs', 'vbe', 'wsf', 'jar', 'msi',
        'asp', 'aspx', 'ascx', 'ashx', 'jsp', 'jspx', 'cfm', 'shtml', 'shtm', 'stm',
        'htaccess', 'htpasswd', 'user', 'ini', 'conf', 'cfg',
    ];

    /* captive portal template: what a login page is made of */
    const WEB_EXT = [
        'html', 'htm', 'css', 'js', 'map', 'json', 'txt', 'list',
        'png', 'jpg', 'jpeg', 'gif', 'svg', 'ico', 'webp', 'bmp',
        'woff', 'woff2', 'ttf', 'otf', 'eot',
    ];

    const CODE_RE = '/<\?(php|=)|<script\b|<!DOCTYPE|<!ENTITY|<!\[CDATA\[/i';
    const BIDI_RE = '/[\x{200E}\x{200F}\x{202A}-\x{202E}\x{2066}-\x{2069}]/u';

    /* ------------------------------------------------------------------ names */

    /**
     * @param string $name file name as sent by the client
     * @param array|null $allowed allowed last extensions (lower case), null = any not executable
     * @param bool $strict exactly one extension
     * @return string|null error
     */
    public static function nameError($name, $allowed = null, $strict = false)
    {
        if (!is_string($name) || $name === '') {
            return gettext('Rejected: the file has no name.');
        }
        if (strlen($name) > 255) {
            return gettext('Rejected: the file name is longer than 255 characters.');
        }
        if (preg_match('//u', $name) !== 1) {
            return gettext('Rejected: the file name is not valid UTF-8.');
        }
        if (preg_match('/[\x00-\x1f\x7f]/', $name) || preg_match(self::BIDI_RE, $name)) {
            return gettext('Rejected: the file name contains control or text-direction characters.');
        }
        if (strpbrk($name, '/\\') !== false || preg_match('/^[A-Za-z]:/', $name)) {
            return gettext('Rejected: the file name contains a path.');
        }
        if ($name[0] === '.') {
            return gettext('Rejected: hidden file names (starting with a dot) are not accepted.');
        }
        $last = substr($name, -1);
        if ($last === '.' || $last === ' ') {
            return gettext('Rejected: the file name ends with a dot or a space.');
        }
        $parts = explode('.', strtolower($name));
        if (count($parts) < 2 && $allowed !== null) {
            return gettext('Rejected: the file name has no extension.');
        }
        if ($strict && count($parts) !== 2) {
            return gettext('Rejected: the file name must have exactly one extension (double extensions are not accepted).');
        }
        array_shift($parts);
        foreach ($parts as $part) {
            if (in_array(trim($part), self::EXEC_EXT, true)) {
                return sprintf(gettext('Rejected: the file name contains the executable extension ".%s".'), trim($part));
            }
        }
        if ($allowed !== null) {
            $ext = end($parts);
            if (!in_array($ext, $allowed, true)) {
                return sprintf(gettext('Rejected: only %s files are accepted here.'), strtoupper(implode('/', $allowed)));
            }
        }
        return null;
    }

    /* ---------------------------------------------------------------- content */

    /**
     * @param string $data content
     * @param int $max size cap in bytes
     * @param bool $markup true when HTML/XML markup is expected (no code check)
     * @return string|null error
     */
    public static function textError($data, $max, $markup = false)
    {
        if (!is_string($data) || trim($data) === '') {
            return gettext('Rejected: the content is empty.');
        }
        if (strlen($data) > $max) {
            return sprintf(gettext('Rejected: the content is larger than %d kB.'), intdiv($max, 1024));
        }
        if (strpos($data, "\0") !== false) {
            return gettext('Rejected: the content contains NUL bytes (binary data).');
        }
        if (preg_match('//u', $data) !== 1) {
            return gettext('Rejected: the content is not valid UTF-8 text.');
        }
        if (!$markup && preg_match(self::CODE_RE, $data)) {
            return gettext('Rejected: the content contains program code or markup (PHP, script, DOCTYPE or ENTITY).');
        }
        return null;
    }

    /**
     * XML document: text rules, no DOCTYPE/ENTITY (no XXE), starts like XML.
     */
    public static function xmlError($data, $max)
    {
        if (($err = self::textError($data, $max, true)) !== null) {
            return $err;
        }
        if (preg_match('/<!DOCTYPE|<!ENTITY|<\?php|<\?=/i', $data)) {
            return gettext('Rejected: the XML document contains a DOCTYPE, an ENTITY or program code.');
        }
        if (!preg_match('/^\s*(\xEF\xBB\xBF)?\s*</', $data)) {
            return gettext('Rejected: the content is not an XML document.');
        }
        return null;
    }

    /**
     * PEM text: only PEM blocks (and white space) with an allowed label.
     * @param array $labels e.g. ['CERTIFICATE'], ['PRIVATE KEY', 'RSA PRIVATE KEY', ...]
     */
    public static function pemError($data, array $labels)
    {
        if (($err = self::textError($data, self::MAX_PEM)) !== null) {
            return $err;
        }
        $re = '/-----BEGIN ([A-Z0-9 ]{1,40})-----\r?\n((?:[A-Za-z0-9-]+:[^\r\n]*\r?\n)*)\r?\n?([A-Za-z0-9+\/=\r\n]+?)-----END \1-----/';
        if (!preg_match_all($re, $data, $m, PREG_SET_ORDER)) {
            return gettext('Rejected: no PEM block found.');
        }
        if (count($m) > 64) {
            return gettext('Rejected: too many PEM blocks.');
        }
        foreach ($m as $blk) {
            if (!in_array($blk[1], $labels, true)) {
                return sprintf(gettext('Rejected: a "%s" block is not accepted here.'), $blk[1]);
            }
            if (base64_decode(preg_replace('/\s+/', '', $blk[3]), true) === false) {
                return gettext('Rejected: a PEM block is not valid base64.');
            }
        }
        if (trim(preg_replace($re, '', $data)) !== '') {
            return gettext('Rejected: there is text outside the PEM blocks.');
        }
        return null;
    }

    /**
     * authorized_keys text: every line empty, a comment, or a public key.
     */
    public static function sshKeysError($data)
    {
        if (!is_string($data) || trim($data) === '') {
            return null; /* the field may be cleared */
        }
        if (($err = self::textError($data, 262144)) !== null) {
            return $err;
        }
        $key = '/(^|\s)(ssh-(rsa|ed25519|dss)|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|'
            . 'sk-ecdsa-sha2-nistp256@openssh\.com)\s+[A-Za-z0-9+\/]{40,}={0,3}(\s|$)/';
        foreach (preg_split('/\r?\n/', $data) as $line) {
            $line = trim($line);
            if ($line === '' || $line[0] === '#') {
                continue;
            }
            if (!preg_match($key, $line)) {
                return gettext('Rejected: an authorized key line is not an SSH public key.');
            }
        }
        return null;
    }

    /**
     * base64 text that must hold a ZIP archive.
     */
    public static function zipBase64Error($b64, array $allowed)
    {
        if (!is_string($b64) || trim($b64) === '') {
            return gettext('Rejected: the archive is empty.');
        }
        $b64 = preg_replace('/\s+/', '', $b64);
        if (preg_match('/^data:[a-z0-9.+\/-]+;base64,/i', $b64, $pfx)) {
            $b64 = substr($b64, strlen($pfx[0]));
        }
        if (preg_match('/^[A-Za-z0-9+\/]*={0,2}$/', $b64) !== 1) {
            return gettext('Rejected: the archive is not base64 encoded.');
        }
        $bin = base64_decode($b64, true);
        if ($bin === false) {
            return gettext('Rejected: the archive is not base64 encoded.');
        }
        return self::zipError($bin, $allowed);
    }

    /**
     * ZIP archive (binary): structure and every entry name, no extraction.
     */
    public static function zipError($bin, array $allowed)
    {
        $len = strlen($bin);
        if ($len < 22) {
            return gettext('Rejected: the archive is empty or damaged.');
        }
        if ($len > self::MAX_ZIP) {
            return sprintf(gettext('Rejected: the archive is larger than %d MB.'), intdiv(self::MAX_ZIP, 1048576));
        }
        if (substr($bin, 0, 4) !== "PK\x03\x04") {
            return gettext('Rejected: the content is not a ZIP archive.');
        }
        $eocd = strrpos($bin, "PK\x05\x06");
        if ($eocd === false || $eocd < $len - 65557 || $eocd + 22 > $len) {
            return gettext('Rejected: the ZIP archive has no end-of-directory record.');
        }
        $e = unpack('vdisk/vcddisk/vndisk/vntotal/Vcdsize/Vcdoff/vclen', substr($bin, $eocd + 4, 18));
        if ($eocd + 22 + $e['clen'] !== $len) {
            return gettext('Rejected: there is data after the end of the ZIP archive.');
        }
        if ($e['disk'] !== 0 || $e['cddisk'] !== 0 || $e['ndisk'] !== $e['ntotal']) {
            return gettext('Rejected: multi-part ZIP archives are not accepted.');
        }
        if ($e['ntotal'] === 0xFFFF || $e['cdsize'] === 0xFFFFFFFF || $e['cdoff'] === 0xFFFFFFFF
            || ($eocd >= 20 && substr($bin, $eocd - 20, 4) === "PK\x06\x07")) {
            return gettext('Rejected: ZIP64 archives are not accepted.');
        }
        if ($e['ntotal'] === 0 || $e['ntotal'] > self::ZIP_MAX_ENTRIES) {
            return sprintf(gettext('Rejected: the archive must hold 1 to %d entries.'), self::ZIP_MAX_ENTRIES);
        }
        if ($e['cdoff'] + $e['cdsize'] > $eocd) {
            return gettext('Rejected: the ZIP directory is damaged.');
        }
        $pos = $e['cdoff'];
        $total = 0;
        $seen = [];
        for ($i = 0; $i < $e['ntotal']; $i++) {
            if ($pos + 46 > $eocd || substr($bin, $pos, 4) !== "PK\x01\x02") {
                return gettext('Rejected: the ZIP directory is damaged.');
            }
            $h = unpack('vmade/vneed/vflags/vmethod/Vtime/Vcrc/Vcsize/Vusize/vnlen/vxlen/vclen/vdisk/viattr/Veattr/Vlho',
                substr($bin, $pos + 4, 42));
            $name = substr($bin, $pos + 46, $h['nlen']);
            $pos += 46 + $h['nlen'] + $h['xlen'] + $h['clen'];
            if ($pos > $eocd || $h['nlen'] === 0) {
                return gettext('Rejected: the ZIP directory is damaged.');
            }
            if ($h['flags'] & 0x0001) {
                return gettext('Rejected: encrypted ZIP entries are not accepted.');
            }
            if ($h['method'] !== 0 && $h['method'] !== 8) {
                return gettext('Rejected: only stored or deflated ZIP entries are accepted.');
            }
            if ($h['lho'] + 30 > $len || substr($bin, $h['lho'], 4) !== "PK\x03\x04") {
                return gettext('Rejected: a ZIP entry points outside the archive.');
            }
            if (($h['made'] >> 8) === 3 && (($h['eattr'] >> 16) & 0xF000) === 0xA000) {
                return sprintf(gettext('Rejected: the archive contains a symbolic link (%s).'), self::show($name));
            }
            if (isset($seen[strtolower($name)])) {
                return sprintf(gettext('Rejected: the archive contains %s twice.'), self::show($name));
            }
            $seen[strtolower($name)] = true;
            if ($name[0] === '/' || strpos($name, '\\') !== false || preg_match('/^[A-Za-z]:/', $name)
                || preg_match('#(^|/)\.\.(/|$)#', $name)) {
                return sprintf(gettext('Rejected: the archive entry %s leaves the target folder.'), self::show($name));
            }
            $isdir = substr($name, -1) === '/';
            $segs = explode('/', rtrim($name, '/'));
            if ($segs[0] === '__MACOSX' || end($segs) === '.DS_Store') {
                /* macOS archive metadata: dropped by the template import, never installed */
                $total += $h['usize'];
                continue;
            }
            $file = $isdir ? null : array_pop($segs);
            foreach ($segs as $seg) {
                if ($seg === '' || $seg[0] === '.' || preg_match('/[\x00-\x1f\x7f]/', $seg)
                    || preg_match('//u', $seg) !== 1 || preg_match(self::BIDI_RE, $seg)) {
                    return sprintf(gettext('Rejected: the archive folder %s is not accepted.'), self::show($name));
                }
            }
            if ($file !== null) {
                if (($err = self::nameError($file, $allowed)) !== null) {
                    return self::show($name) . ': ' . $err;
                }
                if ($h['csize'] > 0 && intdiv($h['usize'], $h['csize']) > self::ZIP_MAX_RATIO) {
                    return sprintf(gettext('Rejected: the archive entry %s is compressed too strongly (zip bomb).'), self::show($name));
                }
                if ($h['csize'] === 0 && $h['usize'] > 0) {
                    return gettext('Rejected: the ZIP directory is damaged.');
                }
                $total += $h['usize'];
                if ($total > self::ZIP_MAX_UNPACKED) {
                    return sprintf(gettext('Rejected: the archive unpacks to more than %d MB.'), intdiv(self::ZIP_MAX_UNPACKED, 1048576));
                }
            }
        }
        return null;
    }

    /**
     * Recursive scan of decoded request data: keys and values valid UTF-8 and
     * free of NUL; with $code also free of program code and markup.
     */
    public static function valueError($value, $code = false, $depth = 0)
    {
        if ($depth > self::MAX_DEPTH) {
            return gettext('Rejected: the request is nested too deeply.');
        }
        if (is_array($value)) {
            foreach ($value as $k => $v) {
                if (is_string($k) && ($err = self::valueError($k, $code, $depth + 1)) !== null) {
                    return $err;
                }
                if (($err = self::valueError($v, $code, $depth + 1)) !== null) {
                    return $err;
                }
            }
            return null;
        }
        if (!is_string($value)) {
            return null;
        }
        if (strpos($value, "\0") !== false) {
            return gettext('Rejected: the request contains NUL bytes.');
        }
        if (preg_match('//u', $value) !== 1) {
            return gettext('Rejected: the request is not valid UTF-8.');
        }
        if ($code && preg_match(self::CODE_RE, $value)) {
            return gettext('Rejected: the import contains program code or markup (PHP, script, DOCTYPE or ENTITY).');
        }
        return null;
    }

    /**
     * One uploaded file from a legacy web page.
     * @param string $name client file name
     * @param string $data content
     * @param array|null $allowed allowed extensions
     * @param int $max size cap in bytes
     * @param string $kind xml | text | binary
     * @param bool $strict exactly one extension
     */
    public static function uploadError($name, $data, $allowed, $max, $kind, $strict = false)
    {
        if (($err = self::nameError($name, $allowed, $strict)) !== null) {
            return $err;
        }
        if (!is_string($data) || $data === '') {
            return gettext('Rejected: the uploaded file is empty.');
        }
        if (strlen($data) > $max) {
            return sprintf(gettext('Rejected: the uploaded file is larger than %d kB.'), intdiv($max, 1024));
        }
        switch ($kind) {
            case 'xml':
                return self::xmlError($data, $max);
            case 'text':
                return self::textError($data, $max);
            default:
                return null;
        }
    }

    /* -------------------------------------------------------------------- API */

    /* [route regex on the normalised path, field path, check, argument] */
    private static function routeRules()
    {
        $cert = ['CERTIFICATE', 'TRUSTED CERTIFICATE', 'X509 CERTIFICATE'];
        $key = ['PRIVATE KEY', 'RSA PRIVATE KEY', 'EC PRIVATE KEY', 'ENCRYPTED PRIVATE KEY', 'EC PARAMETERS'];
        $csr = ['CERTIFICATE REQUEST', 'NEW CERTIFICATE REQUEST'];
        return [
            ['#^/api/captiveportal/service/savetemplate$#', 'content', 'zip', self::WEB_EXT],
            ['#^/api/proxy/template/set$#', 'content', 'zip', self::WEB_EXT],
            ['#^/api/trust/cert/(add|set)$#', 'cert.crt_payload', 'pem', $cert],
            ['#^/api/trust/cert/(add|set)$#', 'cert.prv_payload', 'pem', $key],
            ['#^/api/trust/cert/(add|set)$#', 'cert.csr_payload', 'pem', $csr],
            ['#^/api/trust/ca/(add|set)$#', 'ca.crt_payload', 'pem', $cert],
            ['#^/api/trust/ca/(add|set)$#', 'ca.prv_payload', 'pem', $key],
            ['#^/api/trust/crl/set$#', 'crl.text', 'pem', ['X509 CRL']],
            ['#^/api/auth/user/(add|set)$#', 'user.authorizedkeys', 'sshkeys', null],
            /* imports: any field, no program code */
            ['#^/api/[a-z0-9]+/[a-z0-9]+/(import|upload)[a-z0-9]*$#', '*', 'code', null],
        ];
    }

    /* set/add/import/upload calls that legitimately carry no body */
    const EMPTY_OK = [
        '#^/api/auth/user/addapikey$#',
        '#^/api/acmeclient/certificates/import$#',
    ];

    private static function field(array $data, $path)
    {
        foreach (explode('.', $path) as $p) {
            if (!is_array($data) || !array_key_exists($p, $data)) {
                return null;
            }
            $data = $data[$p];
        }
        return $data;
    }

    /**
     * Checks one API request after its body was parsed into $_POST.
     * @param object $request the controller's request object
     * @return string|null error (answer 400)
     */
    public static function apiRequestError($request)
    {
        $method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
        if (!in_array($method, ['POST', 'PUT', 'PATCH', 'DELETE'], true)) {
            return null;
        }
        $raw = (string)$request->getRawBody();
        $type = strtolower(str_replace(' ', '', (string)$request->getHeader('CONTENT_TYPE')));
        if (strlen($raw) > self::MAX_BODY) {
            return sprintf(gettext('Rejected: the request is larger than %d MB.'), intdiv(self::MAX_BODY, 1048576));
        }
        if (strpos($type, 'multipart/') !== 0) {
            if (strpos($raw, "\0") !== false || stripos($raw, '\\u0000') !== false) {
                return gettext('Rejected: the request contains NUL bytes.');
            }
            if (preg_match('//u', $raw) !== 1) {
                return gettext('Rejected: the request is not valid UTF-8.');
            }
        }
        if (strpos($type, 'application/json') === 0 && trim($raw) !== '') {
            $j = json_decode($raw, true, self::MAX_DEPTH + 2);
            if (!is_array($j)) {
                return gettext('Rejected: the request body must be a JSON object.');
            }
        }
        if (($err = self::valueError($_POST)) !== null) {
            return $err;
        }
        $path = strtolower(str_replace('_', '', (string)parse_url($_SERVER['REQUEST_URI'] ?? '', PHP_URL_PATH)));
        $seg = explode('/', trim($path, '/'));
        $route = '/' . implode('/', array_slice($seg, 0, 4));
        $action = $seg[3] ?? '';
        if (preg_match('/^(set|add|import|upload)/', $action) || $action === 'savetemplate') {
            $exempt = false;
            foreach (self::EMPTY_OK as $re) {
                $exempt = $exempt || preg_match($re, $route);
            }
            if (!$exempt && empty($_POST) && in_array(trim($raw), ['', 'null', '{}', '[]', '""'], true)) {
                return gettext('Rejected: the request carries no data.');
            }
        }
        foreach (self::routeRules() as $r) {
            if (!preg_match($r[0], $route)) {
                continue;
            }
            if ($r[2] === 'code') {
                if (($err = self::valueError($_POST, true)) !== null) {
                    return $err;
                }
                continue;
            }
            $v = self::field($_POST, $r[1]);
            if ($v === null || $v === '') {
                continue;
            }
            if (!is_string($v)) {
                return sprintf(gettext('Rejected: %s must be text.'), $r[1]);
            }
            switch ($r[2]) {
                case 'zip':
                    /* upstream sends 20 characters or fewer when the template is unchanged */
                    $err = strlen($v) > 20 ? self::zipBase64Error($v, $r[3]) : null;
                    break;
                case 'pem':
                    $err = self::pemError($v, $r[3]);
                    break;
                case 'sshkeys':
                    $err = self::sshKeysError($v);
                    break;
                default:
                    $err = null;
            }
            if ($err !== null) {
                return $r[1] . ': ' . $err;
            }
        }
        return null;
    }

    /**
     * Answer 400 with the reason (the GUI shows errorMessage in its dialog).
     */
    public static function reject($response, $message)
    {
        syslog(LOG_WARNING, 'DURG-FW upload guard: ' . ($_SERVER['REQUEST_URI'] ?? '') . ' from '
            . ($_SERVER['REMOTE_ADDR'] ?? '') . ': ' . $message);
        $response->setStatusCode(400, 'Bad Request');
        $response->setContentType('application/json', 'UTF-8');
        $response->setContent([
            'status' => 400,
            'message' => $message,
            'errorTitle' => gettext('Request rejected'),
            'errorMessage' => $message,
        ]);
        $response->send();
        return false;
    }

    /**
     * The one answer every unauthenticated API request gets, whether the
     * endpoint exists or not (no endpoint or feature enumeration).
     */
    public static function unauthenticated($response = null)
    {
        if ($response !== null) {
            $response->setStatusCode(401, 'Unauthorized');
            $response->setContentType('application/json', 'UTF-8');
            $response->setContent(['status' => 401, 'message' => 'Authentication Failed']);
            $response->send();
            return false;
        }
        if (!headers_sent()) {
            header('HTTP/1.1 401 Unauthorized', true, 401);
            header('Content-Type: application/json;charset=utf-8');
        }
        echo json_encode(['status' => 401, 'message' => 'Authentication Failed']);
        return false;
    }

    /**
     * True when the request carries a valid GUI session or API key (used by
     * api.php before it says "endpoint not found").
     */
    public static function requestIsAuthenticated()
    {
        $auth = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
        if ($auth !== '') {
            $p = explode(' ', $auth);
            if (count($p) > 1) {
                $ks = explode(':', (string)base64_decode($p[1]));
                if (count($ks) > 1) {
                    $a = (new \OPNsense\Auth\AuthenticationFactory())->get('Local API');
                    return $a !== null && $a->authenticate($ks[0], $ks[1]);
                }
            }
            return false;
        }
        if (session_status() === PHP_SESSION_ACTIVE) {
            return !empty($_SESSION['Username']);
        }
        if (!empty($_COOKIE[session_name()])) {
            @session_start(['read_and_close' => true]);
            return !empty($_SESSION['Username']);
        }
        return false;
    }

    private static function show($name)
    {
        return '"' . htmlspecialchars(substr(preg_replace('/[\x00-\x1f\x7f]/', '?', (string)$name), 0, 80), ENT_QUOTES) . '"';
    }
}
