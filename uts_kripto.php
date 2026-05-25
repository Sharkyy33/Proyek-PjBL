<?php
// ============================================================
//  UTS KRIPTOGRAFI - Web Tools Kriptografi (Super App)
//  Single File Application | PHP + HTML + CSS
//  Pertemuan 1–7 | Semua tool dalam satu file
// ============================================================

session_start();

// ── ROUTING LOGIC ──────────────────────────────────────────
$tool   = $_POST['tool']   ?? $_GET['tool']   ?? 'home';
$action = $_POST['action'] ?? $_GET['action'] ?? '';

$result  = null;
$error   = null;

switch ($tool) {

    // ────────────────────────────────────────────────────────
    // 1. CAESAR CIPHER
    // ────────────────────────────────────────────────────────
    case 'caesar':
        if ($action === 'process') {
            $text  = $_POST['text']  ?? '';
            $shift = (int)($_POST['shift'] ?? 3);
            $mode  = $_POST['mode']  ?? 'encrypt';

            if (trim($text) === '') {
                $error = 'Teks tidak boleh kosong.';
                break;
            }

            $shift = (($shift % 26) + 26) % 26;
            if ($mode === 'decrypt') $shift = (26 - $shift) % 26;

            $output = '';
            foreach (str_split($text) as $ch) {
                if (ctype_upper($ch)) {
                    $output .= chr((ord($ch) - 65 + $shift) % 26 + 65);
                } elseif (ctype_lower($ch)) {
                    $output .= chr((ord($ch) - 97 + $shift) % 26 + 97);
                } else {
                    $output .= $ch;
                }
            }
            $result = [
                'label'  => $mode === 'encrypt' ? 'Ciphertext' : 'Plaintext',
                'value'  => $output,
                'detail' => "Shift = $shift | Mode = " . ucfirst($mode),
            ];
        }
        break;

    // ────────────────────────────────────────────────────────
    // 2. XOR CIPHER
    // ────────────────────────────────────────────────────────
    case 'xor':
        if ($action === 'process') {
            $text = $_POST['text'] ?? '';
            $key  = $_POST['key']  ?? '';
            $mode = $_POST['mode'] ?? 'encrypt';

            if (trim($text) === '' || trim($key) === '') {
                $error = 'Teks dan kunci tidak boleh kosong.';
                break;
            }

            if ($mode === 'encrypt') {
                // Enkripsi: plaintext → XOR → hex
                $keyLen  = strlen($key);
                $xored   = '';
                for ($i = 0; $i < strlen($text); $i++) {
                    $xored .= chr(ord($text[$i]) ^ ord($key[$i % $keyLen]));
                }
                $hexOut = bin2hex($xored);
                $result = [
                    'label'  => 'Ciphertext (Hex)',
                    'value'  => $hexOut,
                    'detail' => 'XOR enkripsi → bin2hex()',
                ];
            } else {
                // Dekripsi: hex → binary → XOR → plaintext
                if (!ctype_xdigit($text) || strlen($text) % 2 !== 0) {
                    $error = 'Input dekripsi harus berupa string hex yang valid.';
                    break;
                }
                $binary = hex2bin($text);
                $keyLen = strlen($key);
                $plain  = '';
                for ($i = 0; $i < strlen($binary); $i++) {
                    $plain .= chr(ord($binary[$i]) ^ ord($key[$i % $keyLen]));
                }
                $result = [
                    'label'  => 'Plaintext',
                    'value'  => $plain,
                    'detail' => 'hex2bin() → XOR dekripsi',
                ];
            }
        }
        break;

    // ────────────────────────────────────────────────────────
    // 3. SHA-256 HASHING
    // ────────────────────────────────────────────────────────
    case 'sha256':
        if ($action === 'process') {
            $text = $_POST['text'] ?? '';
            if (trim($text) === '') {
                $error = 'Teks tidak boleh kosong.';
                break;
            }
            $hash     = hash('sha256', $text);
            $hash512  = hash('sha512', $text);
            $md5Hash  = md5($text);
            $result   = [
                'label'  => 'SHA-256 Hash',
                'value'  => $hash,
                'detail' => 'SHA-512: ' . $hash512 . ' | MD5: ' . $md5Hash,
                'extras' => [
                    'SHA-512' => $hash512,
                    'MD5'     => $md5Hash,
                    'Length'  => strlen($hash) . ' hex chars (256 bits)',
                ],
            ];
        }
        break;

    // ────────────────────────────────────────────────────────
    // 4. RSA GENERATOR & ENCRYPT
    // ────────────────────────────────────────────────────────
    case 'rsa':
        if ($action === 'generate') {
            $bits = (int)($_POST['bits'] ?? 2048);
            if (!in_array($bits, [1024, 2048, 4096])) $bits = 2048;

            $config = [
                'digest_alg'       => 'sha256',
                'private_key_bits' => $bits,
                'private_key_type' => OPENSSL_KEYTYPE_RSA,
            ];
            $res = openssl_pkey_new($config);
            if (!$res) {
                $error = 'Gagal membuat kunci RSA. Pastikan OpenSSL aktif di PHP.';
                break;
            }
            openssl_pkey_export($res, $privKey);
            $pubDetails = openssl_pkey_get_details($res);
            $pubKey     = $pubDetails['key'];

            $_SESSION['rsa_priv'] = $privKey;
            $_SESSION['rsa_pub']  = $pubKey;

            $result = [
                'label'     => 'Kunci RSA-' . $bits . ' Berhasil Dibuat',
                'value'     => $pubKey,
                'detail'    => 'Private key tersimpan di sesi browser.',
                'priv_key'  => $privKey,
                'pub_key'   => $pubKey,
            ];
        } elseif ($action === 'encrypt') {
            $plaintext = $_POST['plaintext'] ?? '';
            $pubPem    = $_POST['pub_key']   ?? ($_SESSION['rsa_pub'] ?? '');

            if (trim($plaintext) === '' || trim($pubPem) === '') {
                $error = 'Teks dan kunci publik tidak boleh kosong.';
                break;
            }
            $pubKey = openssl_pkey_get_public($pubPem);
            if (!$pubKey) {
                $error = 'Kunci publik tidak valid.';
                break;
            }
            $encrypted = '';
            if (!openssl_public_encrypt($plaintext, $encrypted, $pubKey)) {
                $error = 'Enkripsi gagal. Teks terlalu panjang untuk ukuran kunci ini.';
                break;
            }
            $result = [
                'label'  => 'RSA Encrypted (Base64)',
                'value'  => base64_encode($encrypted),
                'detail' => 'Terenkripsi dengan kunci publik RSA | PKCS#1',
            ];
        } elseif ($action === 'decrypt') {
            $cipherB64 = $_POST['cipher']   ?? '';
            $privPem   = $_POST['priv_key'] ?? ($_SESSION['rsa_priv'] ?? '');

            if (trim($cipherB64) === '' || trim($privPem) === '') {
                $error = 'Ciphertext dan kunci privat tidak boleh kosong.';
                break;
            }
            $privKey   = openssl_pkey_get_private($privPem);
            if (!$privKey) { $error = 'Kunci privat tidak valid.'; break; }

            $cipher    = base64_decode($cipherB64);
            $decrypted = '';
            if (!openssl_private_decrypt($cipher, $decrypted, $privKey)) {
                $error = 'Dekripsi gagal.';
                break;
            }
            $result = [
                'label'  => 'Plaintext Terdekripsi',
                'value'  => $decrypted,
                'detail' => 'Berhasil didekripsi dengan kunci privat RSA',
            ];
        }
        break;

    // ────────────────────────────────────────────────────────
    // 5. DIGITAL SIGNATURE
    // ────────────────────────────────────────────────────────
    case 'signature':
        if ($action === 'generate_keys') {
            $config = [
                'digest_alg'       => 'sha256',
                'private_key_bits' => 2048,
                'private_key_type' => OPENSSL_KEYTYPE_RSA,
            ];
            $res = openssl_pkey_new($config);
            if (!$res) { $error = 'Gagal membuat kunci. OpenSSL diperlukan.'; break; }
            openssl_pkey_export($res, $privKey);
            $pubDetails = openssl_pkey_get_details($res);
            $pubKey     = $pubDetails['key'];

            $_SESSION['sig_priv'] = $privKey;
            $_SESSION['sig_pub']  = $pubKey;

            $result = [
                'label'    => 'Keypair Tanda Tangan Digital Dibuat',
                'value'    => $pubKey,
                'priv_key' => $privKey,
                'pub_key'  => $pubKey,
                'detail'   => 'RSA-2048 + SHA-256 | Private key tersimpan di sesi',
            ];
        } elseif ($action === 'sign') {
            $document = $_POST['document'] ?? '';
            $privPem  = $_POST['priv_key'] ?? ($_SESSION['sig_priv'] ?? '');

            if (trim($document) === '' || trim($privPem) === '') {
                $error = 'Dokumen dan kunci privat tidak boleh kosong.';
                break;
            }
            $privKey = openssl_pkey_get_private($privPem);
            if (!$privKey) { $error = 'Kunci privat tidak valid.'; break; }

            $signature = '';
            if (!openssl_sign($document, $signature, $privKey, OPENSSL_ALGO_SHA256)) {
                $error = 'Gagal membuat tanda tangan.';
                break;
            }
            $sigB64   = base64_encode($signature);
            $docHash  = hash('sha256', $document);
            $result   = [
                'label'     => 'Tanda Tangan Digital (Base64)',
                'value'     => $sigB64,
                'doc_hash'  => $docHash,
                'detail'    => 'SHA-256 + RSA | Hash dokumen: ' . substr($docHash, 0, 16) . '...',
            ];
        } elseif ($action === 'verify') {
            $document  = $_POST['document']  ?? '';
            $sigB64    = $_POST['signature'] ?? '';
            $pubPem    = $_POST['pub_key']   ?? ($_SESSION['sig_pub'] ?? '');

            if (trim($document) === '' || trim($sigB64) === '' || trim($pubPem) === '') {
                $error = 'Dokumen, tanda tangan, dan kunci publik diperlukan.';
                break;
            }
            $pubKey    = openssl_pkey_get_public($pubPem);
            if (!$pubKey) { $error = 'Kunci publik tidak valid.'; break; }

            $signature = base64_decode($sigB64);
            $verify    = openssl_verify($document, $signature, $pubKey, OPENSSL_ALGO_SHA256);

            if ($verify === 1) {
                $result = [
                    'label'   => '✔ Tanda Tangan VALID',
                    'value'   => 'Dokumen asli dan tidak dimanipulasi.',
                    'valid'   => true,
                    'detail'  => 'Hash SHA-256: ' . hash('sha256', $document),
                ];
            } elseif ($verify === 0) {
                $result = [
                    'label'  => '✘ Tanda Tangan TIDAK VALID',
                    'value'  => 'Dokumen mungkin telah dimodifikasi atau kunci tidak cocok.',
                    'valid'  => false,
                    'detail' => 'Verifikasi openssl_verify() gagal.',
                ];
            } else {
                $error = 'Error saat verifikasi tanda tangan.';
            }
        }
        break;

    default:
        $tool = 'home';
        break;
}

// ── Helper: active tab class ───────────────────────────────
function isActive(string $t): string {
    global $tool;
    return $t === $tool ? 'nav-active' : '';
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>CryptoLab — Web Tools Kriptografi</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Playfair+Display:wght@700;900&family=DM+Sans:wght@300;400;500;600&family=JetBrains+Mono:wght@400;600&display=swap" rel="stylesheet">
<style>
/* ── CSS VARIABLES ─────────────────────────────────── */
:root {
    --navy:      #0a1628;
    --navy-mid:  #0f2044;
    --navy-card: #132251;
    --blue:      #1e5aff;
    --blue-lt:   #4d8bff;
    --blue-glow: #1e5aff44;
    --sky:       #e8f0ff;
    --white:     #f7faff;
    --silver:    #c8d8f5;
    --gold:      #f0c96e;
    --radius:    14px;
    --radius-sm: 8px;
    --shadow:    0 8px 40px rgba(30,90,255,.18);
    --shadow-lg: 0 20px 60px rgba(10,22,40,.55);
    --ff-head:   'Playfair Display', Georgia, serif;
    --ff-body:   'DM Sans', sans-serif;
    --ff-mono:   'JetBrains Mono', monospace;
    --trans:     .25s cubic-bezier(.4,0,.2,1);
}

/* ── RESET & BASE ───────────────────────────────────── */
*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
html { scroll-behavior: smooth; }
body {
    font-family: var(--ff-body);
    background: var(--navy);
    color: var(--white);
    min-height: 100vh;
    overflow-x: hidden;
}

/* ── BACKGROUND MESH ────────────────────────────────── */
body::before {
    content: '';
    position: fixed; inset: 0;
    background:
        radial-gradient(ellipse 80% 60% at 20% 10%,  #1e5aff22 0%, transparent 60%),
        radial-gradient(ellipse 60% 50% at 80% 80%,  #0a4ccc1a 0%, transparent 55%),
        radial-gradient(ellipse 40% 40% at 50% 50%,  #0d1e3d   0%, transparent 100%);
    pointer-events: none;
    z-index: 0;
}

/* ── HEADER ─────────────────────────────────────────── */
header {
    position: relative; z-index: 10;
    display: flex; align-items: center; justify-content: space-between;
    padding: 1.4rem 3rem;
    background: rgba(10,22,40,.85);
    backdrop-filter: blur(18px);
    border-bottom: 1px solid #1e5aff33;
}
.logo {
    display: flex; align-items: center; gap: .9rem;
}
.logo-icon {
    width: 44px; height: 44px;
    background: linear-gradient(135deg, var(--blue), #0a4ccc);
    border-radius: 12px;
    display: grid; place-items: center;
    font-size: 1.3rem;
    box-shadow: 0 0 20px var(--blue-glow);
    flex-shrink: 0;
}
.logo h1 {
    font-family: var(--ff-head);
    font-size: 1.45rem;
    font-weight: 900;
    letter-spacing: -.5px;
    background: linear-gradient(90deg, #fff, var(--blue-lt));
    -webkit-background-clip: text; -webkit-text-fill-color: transparent;
}
.logo p {
    font-size: .7rem;
    color: var(--silver);
    letter-spacing: .08em;
    text-transform: uppercase;
    margin-top: 1px;
}
.header-badge {
    font-size: .72rem;
    color: var(--gold);
    background: rgba(240,201,110,.12);
    border: 1px solid rgba(240,201,110,.3);
    padding: .35rem .9rem;
    border-radius: 99px;
    letter-spacing: .07em;
    text-transform: uppercase;
}

/* ── LAYOUT ─────────────────────────────────────────── */
.wrapper {
    position: relative; z-index: 1;
    display: flex;
    min-height: calc(100vh - 73px);
}

/* ── SIDEBAR NAV ────────────────────────────────────── */
nav.sidebar {
    width: 240px; flex-shrink: 0;
    padding: 2rem 1.2rem;
    background: rgba(15,32,68,.6);
    backdrop-filter: blur(12px);
    border-right: 1px solid #1e5aff22;
    display: flex; flex-direction: column; gap: .4rem;
}
.nav-label {
    font-size: .65rem;
    text-transform: uppercase;
    letter-spacing: .12em;
    color: #4d8bff99;
    padding: .5rem .8rem .3rem;
    margin-top: .5rem;
}
nav.sidebar a {
    display: flex; align-items: center; gap: .75rem;
    padding: .75rem 1rem;
    border-radius: var(--radius-sm);
    text-decoration: none;
    color: var(--silver);
    font-size: .875rem;
    font-weight: 500;
    transition: var(--trans);
    border: 1px solid transparent;
    position: relative;
    overflow: hidden;
}
nav.sidebar a::before {
    content: '';
    position: absolute; left: 0; top: 0; bottom: 0;
    width: 0; background: var(--blue-glow);
    transition: width var(--trans);
}
nav.sidebar a:hover {
    color: var(--white);
    background: rgba(30,90,255,.12);
    border-color: #1e5aff33;
}
nav.sidebar a:hover::before { width: 3px; }
nav.sidebar a.nav-active {
    color: var(--white);
    background: linear-gradient(90deg, rgba(30,90,255,.25), rgba(30,90,255,.08));
    border-color: #1e5aff55;
    box-shadow: inset 0 0 20px rgba(30,90,255,.1);
}
nav.sidebar a.nav-active::before { width: 3px; background: var(--blue); }
.nav-icon { font-size: 1.1rem; width: 22px; text-align: center; }

/* ── MAIN CONTENT ───────────────────────────────────── */
main {
    flex: 1;
    padding: 2.5rem 3rem;
    overflow-y: auto;
}

/* ── PAGE TITLE ─────────────────────────────────────── */
.page-title {
    margin-bottom: 2rem;
}
.page-title h2 {
    font-family: var(--ff-head);
    font-size: 2rem;
    font-weight: 700;
    color: var(--white);
    line-height: 1.2;
}
.page-title p {
    color: var(--silver);
    font-size: .9rem;
    margin-top: .4rem;
}
.title-line {
    width: 48px; height: 3px;
    background: linear-gradient(90deg, var(--blue), var(--blue-lt));
    border-radius: 99px;
    margin-top: .8rem;
}

/* ── CARD ───────────────────────────────────────────── */
.card {
    background: rgba(19,34,81,.7);
    backdrop-filter: blur(10px);
    border: 1px solid #1e5aff22;
    border-radius: var(--radius);
    padding: 2rem;
    box-shadow: var(--shadow);
    margin-bottom: 1.5rem;
}
.card-title {
    font-size: .8rem;
    text-transform: uppercase;
    letter-spacing: .1em;
    color: var(--blue-lt);
    margin-bottom: 1.2rem;
    display: flex; align-items: center; gap: .5rem;
}
.card-title::after {
    content: '';
    flex: 1; height: 1px;
    background: linear-gradient(90deg, #1e5aff44, transparent);
}

/* ── FORM CONTROLS ──────────────────────────────────── */
.form-group { margin-bottom: 1.2rem; }
label {
    display: block;
    font-size: .8rem;
    color: var(--silver);
    letter-spacing: .05em;
    margin-bottom: .5rem;
    text-transform: uppercase;
}
input[type="text"],
input[type="number"],
textarea,
select {
    width: 100%;
    background: rgba(10,22,40,.8);
    border: 1px solid #1e5aff33;
    border-radius: var(--radius-sm);
    color: var(--white);
    font-family: var(--ff-body);
    font-size: .9rem;
    padding: .75rem 1rem;
    transition: var(--trans);
    outline: none;
    appearance: none;
}
input[type="text"]:focus,
input[type="number"]:focus,
textarea:focus,
select:focus {
    border-color: var(--blue);
    box-shadow: 0 0 0 3px var(--blue-glow);
    background: rgba(15,32,68,.9);
}
textarea { resize: vertical; min-height: 110px; font-family: var(--ff-body); }
select { cursor: pointer; background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='12' height='8' fill='%234d8bff'%3E%3Cpath d='M1 1l5 5 5-5'/%3E%3C/svg%3E"); background-repeat: no-repeat; background-position: right 1rem center; padding-right: 2.5rem; }

.row { display: flex; gap: 1rem; }
.row .form-group { flex: 1; }

/* ── BUTTONS ────────────────────────────────────────── */
.btn {
    display: inline-flex; align-items: center; gap: .5rem;
    padding: .75rem 1.6rem;
    border-radius: var(--radius-sm);
    border: none; cursor: pointer;
    font-family: var(--ff-body);
    font-size: .875rem;
    font-weight: 600;
    letter-spacing: .03em;
    transition: var(--trans);
    text-decoration: none;
}
.btn-primary {
    background: linear-gradient(135deg, var(--blue), #0a4ccc);
    color: #fff;
    box-shadow: 0 4px 20px rgba(30,90,255,.4);
}
.btn-primary:hover {
    transform: translateY(-2px);
    box-shadow: 0 8px 30px rgba(30,90,255,.55);
}
.btn-outline {
    background: transparent;
    color: var(--blue-lt);
    border: 1px solid #1e5aff55;
}
.btn-outline:hover {
    background: rgba(30,90,255,.12);
    border-color: var(--blue);
}
.btn-sm { padding: .5rem 1rem; font-size: .8rem; }
.btn-group { display: flex; flex-wrap: wrap; gap: .75rem; margin-top: .5rem; }

/* ── RESULT BOX ─────────────────────────────────────── */
.result-box {
    margin-top: 1.5rem;
    background: rgba(10,22,40,.9);
    border: 1px solid var(--blue);
    border-radius: var(--radius);
    overflow: hidden;
    animation: slideUp .35s ease both;
}
@keyframes slideUp {
    from { opacity: 0; transform: translateY(12px); }
    to   { opacity: 1; transform: translateY(0); }
}
.result-header {
    padding: .75rem 1.2rem;
    background: linear-gradient(90deg, rgba(30,90,255,.25), rgba(30,90,255,.08));
    border-bottom: 1px solid #1e5aff33;
    display: flex; align-items: center; justify-content: space-between;
    gap: .5rem;
}
.result-label {
    font-size: .8rem;
    font-weight: 600;
    color: var(--blue-lt);
    text-transform: uppercase;
    letter-spacing: .08em;
}
.result-value {
    padding: 1.2rem;
    font-family: var(--ff-mono);
    font-size: .82rem;
    color: var(--gold);
    word-break: break-all;
    line-height: 1.7;
    white-space: pre-wrap;
}
.result-detail {
    padding: .6rem 1.2rem 1rem;
    font-size: .78rem;
    color: var(--silver);
    font-family: var(--ff-mono);
    opacity: .75;
    border-top: 1px solid #1e5aff22;
    word-break: break-all;
}
.result-extras {
    padding: 1rem 1.2rem;
    border-top: 1px solid #1e5aff22;
    display: flex; flex-direction: column; gap: .6rem;
}
.extra-row {
    display: flex; gap: .8rem; align-items: flex-start;
}
.extra-key {
    font-size: .75rem; font-weight: 600;
    color: var(--blue-lt);
    text-transform: uppercase;
    min-width: 70px; flex-shrink: 0;
    margin-top: .1rem;
}
.extra-val {
    font-family: var(--ff-mono);
    font-size: .77rem;
    color: var(--silver);
    word-break: break-all;
    line-height: 1.5;
}

/* Valid / Invalid badge */
.badge-valid {
    display: inline-block;
    background: rgba(34,197,94,.15);
    border: 1px solid rgba(34,197,94,.4);
    color: #4ade80;
    padding: .25rem .8rem;
    border-radius: 99px;
    font-size: .78rem;
    font-weight: 600;
}
.badge-invalid {
    display: inline-block;
    background: rgba(239,68,68,.15);
    border: 1px solid rgba(239,68,68,.4);
    color: #f87171;
    padding: .25rem .8rem;
    border-radius: 99px;
    font-size: .78rem;
    font-weight: 600;
}

/* ── ERROR BOX ──────────────────────────────────────── */
.error-box {
    margin-top: 1.2rem;
    background: rgba(239,68,68,.12);
    border: 1px solid rgba(239,68,68,.35);
    border-radius: var(--radius-sm);
    padding: .9rem 1.2rem;
    color: #fca5a5;
    font-size: .875rem;
    display: flex; align-items: center; gap: .6rem;
    animation: slideUp .3s ease both;
}

/* ── COPY BTN ───────────────────────────────────────── */
.copy-btn {
    background: rgba(30,90,255,.2);
    border: 1px solid #1e5aff44;
    color: var(--blue-lt);
    border-radius: 6px;
    padding: .3rem .7rem;
    font-size: .72rem;
    cursor: pointer;
    font-family: var(--ff-body);
    transition: var(--trans);
}
.copy-btn:hover { background: rgba(30,90,255,.35); color: #fff; }

/* ── HOME GRID ──────────────────────────────────────── */
.home-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(200px, 1fr));
    gap: 1.2rem;
    margin-top: 1rem;
}
.home-card {
    background: rgba(19,34,81,.7);
    border: 1px solid #1e5aff22;
    border-radius: var(--radius);
    padding: 1.8rem 1.5rem;
    text-align: center;
    text-decoration: none;
    color: inherit;
    transition: var(--trans);
    position: relative; overflow: hidden;
}
.home-card::before {
    content: '';
    position: absolute; inset: 0;
    background: radial-gradient(ellipse at 50% 0%, rgba(30,90,255,.15), transparent 70%);
    opacity: 0; transition: opacity var(--trans);
}
.home-card:hover {
    transform: translateY(-4px);
    border-color: #1e5aff66;
    box-shadow: 0 12px 40px rgba(30,90,255,.2);
}
.home-card:hover::before { opacity: 1; }
.home-card-icon {
    font-size: 2.2rem;
    margin-bottom: 1rem;
    display: block;
    filter: drop-shadow(0 4px 12px rgba(30,90,255,.5));
}
.home-card h3 {
    font-family: var(--ff-head);
    font-size: 1rem;
    margin-bottom: .4rem;
    color: var(--white);
}
.home-card p {
    font-size: .78rem;
    color: var(--silver);
    line-height: 1.5;
}
.home-card .tool-num {
    position: absolute; top: .8rem; right: .9rem;
    font-size: .65rem; font-family: var(--ff-mono);
    color: var(--blue-lt); opacity: .5;
}

/* ── DIVIDER ─────────────────────────────────────────── */
.divider {
    height: 1px;
    background: linear-gradient(90deg, transparent, #1e5aff44, transparent);
    margin: 1.5rem 0;
}

/* ── INFO STRIP ──────────────────────────────────────── */
.info-strip {
    background: rgba(30,90,255,.08);
    border: 1px solid #1e5aff22;
    border-radius: var(--radius-sm);
    padding: .7rem 1rem;
    font-size: .8rem;
    color: var(--silver);
    display: flex; align-items: center; gap: .6rem;
    margin-bottom: 1.2rem;
}

/* ── FOOTER ─────────────────────────────────────────── */
footer {
    position: relative; z-index: 1;
    text-align: center;
    padding: 1.2rem;
    background: rgba(10,22,40,.8);
    border-top: 1px solid #1e5aff22;
    font-size: .75rem;
    color: #4d6a9a;
    letter-spacing: .05em;
}

/* ── SCROLL BAR ─────────────────────────────────────── */
::-webkit-scrollbar { width: 6px; }
::-webkit-scrollbar-track { background: var(--navy); }
::-webkit-scrollbar-thumb { background: #1e5aff44; border-radius: 3px; }
::-webkit-scrollbar-thumb:hover { background: var(--blue); }

/* ── RESPONSIVE ─────────────────────────────────────── */
@media (max-width: 900px) {
    header { padding: 1rem 1.5rem; }
    nav.sidebar { width: 195px; }
    main { padding: 2rem 1.5rem; }
}
@media (max-width: 680px) {
    .wrapper { flex-direction: column; }
    nav.sidebar { width: 100%; flex-direction: row; flex-wrap: wrap; padding: 1rem; border-right: none; border-bottom: 1px solid #1e5aff22; }
    .nav-label { display: none; }
    nav.sidebar a { padding: .5rem .75rem; font-size: .8rem; }
    main { padding: 1.5rem 1rem; }
    header { padding: 1rem; }
    .row { flex-direction: column; gap: 0; }
    .home-grid { grid-template-columns: 1fr 1fr; }
}
</style>
</head>
<body>

<!-- ══════════════════════════════════════════════════════
     HEADER
═══════════════════════════════════════════════════════ -->
<header>
    <div class="logo">
        <div class="logo-icon">🔐</div>
        <div>
            <h1>CryptoLab</h1>
            <p>Web Tools Kriptografi</p>
        </div>
    </div>
    <div class="header-badge">UTS Kriptografi · PHP</div>
</header>

<!-- ══════════════════════════════════════════════════════
     LAYOUT WRAPPER
═══════════════════════════════════════════════════════ -->
<div class="wrapper">

<!-- ── SIDEBAR ─────────────────────────────────────── -->
<nav class="sidebar">
    <a href="?tool=home" class="<?= isActive('home') ?>">
        <span class="nav-icon">🏠</span> Beranda
    </a>

    <div class="nav-label">Alat Enkripsi</div>
    <a href="?tool=caesar" class="<?= isActive('caesar') ?>">
        <span class="nav-icon">🔤</span> Caesar Cipher
    </a>
    <a href="?tool=xor" class="<?= isActive('xor') ?>">
        <span class="nav-icon">⊕</span> XOR Cipher
    </a>

    <div class="nav-label">Hashing & PKI</div>
    <a href="?tool=sha256" class="<?= isActive('sha256') ?>">
        <span class="nav-icon">🔑</span> SHA-256 Hashing
    </a>
    <a href="?tool=rsa" class="<?= isActive('rsa') ?>">
        <span class="nav-icon">🏦</span> RSA Encrypt
    </a>

    <div class="nav-label">Autentikasi</div>
    <a href="?tool=signature" class="<?= isActive('signature') ?>">
        <span class="nav-icon">✍️</span> Digital Signature
    </a>
</nav>

<!-- ── MAIN ────────────────────────────────────────── -->
<main>

<?php switch ($tool): case 'home': ?>
<div class="page-title">
    <h2>Selamat Datang di CryptoLab</h2>
    <p>Pilih alat kriptografi dari menu kiri atau kartu di bawah ini.</p>
    <div class="title-line"></div>
</div>

<div class="home-grid">
    <a href="?tool=caesar" class="home-card">
        <span class="home-card-icon">🔤</span>
        <div class="tool-num">01</div>
        <h3>Caesar Cipher</h3>
        <p>Enkripsi & dekripsi teks dengan pergeseran alfabet klasik.</p>
    </a>
    <a href="?tool=xor" class="home-card">
        <span class="home-card-icon">⊕</span>
        <div class="tool-num">02</div>
        <h3>XOR Cipher</h3>
        <p>Enkripsi dengan operasi XOR dan output dalam format Hex.</p>
    </a>
    <a href="?tool=sha256" class="home-card">
        <span class="home-card-icon">🔑</span>
        <div class="tool-num">03</div>
        <h3>SHA-256 Hash</h3>
        <p>Buat hash kriptografi SHA-256, SHA-512, dan MD5.</p>
    </a>
    <a href="?tool=rsa" class="home-card">
        <span class="home-card-icon">🏦</span>
        <div class="tool-num">04</div>
        <h3>RSA Generator</h3>
        <p>Buat keypair RSA dan enkripsi/dekripsi teks dengan OpenSSL.</p>
    </a>
    <a href="?tool=signature" class="home-card">
        <span class="home-card-icon">✍️</span>
        <div class="tool-num">05</div>
        <h3>Digital Signature</h3>
        <p>Tanda tangani dan verifikasi dokumen secara digital.</p>
    </a>
</div>

<div class="divider"></div>

<div class="card">
    <div class="card-title">📚 Tentang Aplikasi</div>
    <p style="color:var(--silver);font-size:.875rem;line-height:1.8;">
        <strong style="color:var(--white);">CryptoLab</strong> adalah aplikasi single-file PHP yang mengimplementasikan
        lima tool kriptografi dari pertemuan 1–7. Semua logika pemrosesan dan antarmuka
        pengguna berada dalam satu file <code style="font-family:var(--ff-mono);color:var(--gold)">uts_kripto.php</code>
        menggunakan pola routing berbasis <code style="font-family:var(--ff-mono);color:var(--gold)">switch-case</code>.
    </p>
    <div class="divider"></div>
    <div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(160px,1fr));gap:.8rem;margin-top:.5rem;">
        <?php foreach (['Caesar Cipher','XOR + Hex','SHA-256/512/MD5','RSA OpenSSL','Digital Sig.'] as $f): ?>
        <div style="background:rgba(30,90,255,.1);border:1px solid #1e5aff33;border-radius:8px;padding:.7rem 1rem;font-size:.8rem;color:var(--silver);">
            <span style="color:#4ade80;margin-right:.4rem;">✓</span><?= $f ?>
        </div>
        <?php endforeach; ?>
    </div>
</div>

<?php break; case 'caesar': ?>
<div class="page-title">
    <h2>Caesar Cipher</h2>
    <p>Enkripsi & dekripsi teks menggunakan pergeseran alfabet (ROT-n).</p>
    <div class="title-line"></div>
</div>

<div class="info-strip">
    💡 Caesar Cipher menggeser setiap huruf sejauh <em>n</em> posisi dalam alfabet. Contoh: shift 3, A→D.
</div>

<div class="card">
    <div class="card-title">🔤 Parameter Enkripsi</div>
    <form method="POST" action="?tool=caesar">
        <input type="hidden" name="action" value="process">
        <div class="form-group">
            <label>Teks Input</label>
            <textarea name="text" placeholder="Masukkan plaintext atau ciphertext di sini..."><?= htmlspecialchars($_POST['text'] ?? '') ?></textarea>
        </div>
        <div class="row">
            <div class="form-group">
                <label>Shift (Pergeseran) — 1 hingga 25</label>
                <input type="number" name="shift" min="1" max="25" value="<?= htmlspecialchars($_POST['shift'] ?? '3') ?>">
            </div>
            <div class="form-group">
                <label>Mode Operasi</label>
                <select name="mode">
                    <option value="encrypt" <?= (($_POST['mode']??'encrypt')==='encrypt')?'selected':'' ?>>🔒 Enkripsi (Plaintext → Ciphertext)</option>
                    <option value="decrypt" <?= (($_POST['mode']??'')==='decrypt')?'selected':'' ?>>🔓 Dekripsi (Ciphertext → Plaintext)</option>
                </select>
            </div>
        </div>
        <div class="btn-group">
            <button type="submit" class="btn btn-primary">▶ Proses Caesar Cipher</button>
            <a href="?tool=caesar" class="btn btn-outline">↺ Reset</a>
        </div>
    </form>

    <?php if ($error): ?>
    <div class="error-box">⚠ <?= htmlspecialchars($error) ?></div>
    <?php endif; ?>

    <?php if ($result): ?>
    <div class="result-box">
        <div class="result-header">
            <span class="result-label"><?= htmlspecialchars($result['label']) ?></span>
            <button class="copy-btn" onclick="copyText('caesar-out')">📋 Salin</button>
        </div>
        <div class="result-value" id="caesar-out"><?= htmlspecialchars($result['value']) ?></div>
        <div class="result-detail"><?= htmlspecialchars($result['detail']) ?></div>
    </div>
    <?php endif; ?>
</div>

<?php break; case 'xor': ?>
<div class="page-title">
    <h2>XOR Cipher</h2>
    <p>Enkripsi dengan operasi XOR bit-per-bit, hasil ditampilkan sebagai Hexadecimal.</p>
    <div class="title-line"></div>
</div>

<div class="info-strip">
    💡 Enkripsi: teks ⊕ kunci → biner → <code style="font-family:var(--ff-mono)">bin2hex()</code>. Dekripsi: hex → <code style="font-family:var(--ff-mono)">hex2bin()</code> → ⊕ kunci → plaintext.
</div>

<div class="card">
    <div class="card-title">⊕ Parameter XOR</div>
    <form method="POST" action="?tool=xor">
        <input type="hidden" name="action" value="process">
        <div class="form-group">
            <label>Teks Input</label>
            <textarea name="text" placeholder="Plaintext untuk enkripsi, atau string Hex untuk dekripsi..."><?= htmlspecialchars($_POST['text'] ?? '') ?></textarea>
        </div>
        <div class="row">
            <div class="form-group">
                <label>Kunci XOR</label>
                <input type="text" name="key" placeholder="Contoh: SecretKey123" value="<?= htmlspecialchars($_POST['key'] ?? '') ?>">
            </div>
            <div class="form-group">
                <label>Mode Operasi</label>
                <select name="mode">
                    <option value="encrypt" <?= (($_POST['mode']??'encrypt')==='encrypt')?'selected':'' ?>>🔒 Enkripsi → Hex</option>
                    <option value="decrypt" <?= (($_POST['mode']??'')==='decrypt')?'selected':'' ?>>🔓 Dekripsi ← Hex</option>
                </select>
            </div>
        </div>
        <div class="btn-group">
            <button type="submit" class="btn btn-primary">▶ Proses XOR Cipher</button>
            <a href="?tool=xor" class="btn btn-outline">↺ Reset</a>
        </div>
    </form>

    <?php if ($error): ?><div class="error-box">⚠ <?= htmlspecialchars($error) ?></div><?php endif; ?>
    <?php if ($result): ?>
    <div class="result-box">
        <div class="result-header">
            <span class="result-label"><?= htmlspecialchars($result['label']) ?></span>
            <button class="copy-btn" onclick="copyText('xor-out')">📋 Salin</button>
        </div>
        <div class="result-value" id="xor-out"><?= htmlspecialchars($result['value']) ?></div>
        <div class="result-detail"><?= htmlspecialchars($result['detail']) ?></div>
    </div>
    <?php endif; ?>
</div>

<?php break; case 'sha256': ?>
<div class="page-title">
    <h2>SHA-256 Hashing Generator</h2>
    <p>Hasilkan hash kriptografi satu-arah dari teks masukan.</p>
    <div class="title-line"></div>
</div>

<div class="info-strip">
    💡 Hash bersifat <strong>satu arah</strong> — tidak bisa di-balik (irreversible). SHA-256 menghasilkan 256 bit (64 karakter hex).
</div>

<div class="card">
    <div class="card-title">🔑 Generate Hash</div>
    <form method="POST" action="?tool=sha256">
        <input type="hidden" name="action" value="process">
        <div class="form-group">
            <label>Teks / Pesan / Dokumen</label>
            <textarea name="text" placeholder="Masukkan teks yang akan di-hash..."><?= htmlspecialchars($_POST['text'] ?? '') ?></textarea>
        </div>
        <div class="btn-group">
            <button type="submit" class="btn btn-primary">🔑 Generate Hash</button>
            <a href="?tool=sha256" class="btn btn-outline">↺ Reset</a>
        </div>
    </form>

    <?php if ($error): ?><div class="error-box">⚠ <?= htmlspecialchars($error) ?></div><?php endif; ?>
    <?php if ($result): ?>
    <div class="result-box">
        <div class="result-header">
            <span class="result-label"><?= htmlspecialchars($result['label']) ?></span>
            <button class="copy-btn" onclick="copyText('sha-out')">📋 Salin SHA-256</button>
        </div>
        <div class="result-value" id="sha-out"><?= htmlspecialchars($result['value']) ?></div>
        <?php if (!empty($result['extras'])): ?>
        <div class="result-extras">
            <?php foreach ($result['extras'] as $k => $v): ?>
            <div class="extra-row">
                <div class="extra-key"><?= htmlspecialchars($k) ?></div>
                <div class="extra-val"><?= htmlspecialchars($v) ?></div>
            </div>
            <?php endforeach; ?>
        </div>
        <?php endif; ?>
    </div>
    <?php endif; ?>
</div>

<?php break; case 'rsa': ?>
<div class="page-title">
    <h2>RSA Generator &amp; Encrypt</h2>
    <p>Buat keypair RSA via OpenSSL, lalu enkripsi dan dekripsi pesan.</p>
    <div class="title-line"></div>
</div>

<div class="info-strip">
    💡 RSA adalah algoritma kriptografi asimetris. Enkripsi menggunakan <em>kunci publik</em>, dekripsi menggunakan <em>kunci privat</em>.
</div>

<!-- Generate Keys -->
<div class="card">
    <div class="card-title">🔧 Langkah 1 — Generate Keypair RSA</div>
    <form method="POST" action="?tool=rsa">
        <input type="hidden" name="action" value="generate">
        <div class="form-group">
            <label>Ukuran Kunci</label>
            <select name="bits">
                <option value="1024">1024-bit (cepat, uji coba)</option>
                <option value="2048" selected>2048-bit (standar)</option>
                <option value="4096">4096-bit (kuat, lambat)</option>
            </select>
        </div>
        <div class="btn-group">
            <button type="submit" class="btn btn-primary">🔧 Generate Keypair</button>
        </div>
    </form>
    <?php if ($action === 'generate' && $result): ?>
    <div class="result-box">
        <div class="result-header">
            <span class="result-label"><?= htmlspecialchars($result['label']) ?></span>
            <button class="copy-btn" onclick="copyText('rsa-pub')">📋 Salin Public Key</button>
        </div>
        <div style="padding:1rem 1.2rem;">
            <div style="font-size:.75rem;color:var(--silver);text-transform:uppercase;letter-spacing:.08em;margin-bottom:.5rem;">Public Key</div>
            <pre id="rsa-pub" style="font-family:var(--ff-mono);font-size:.72rem;color:var(--gold);word-break:break-all;white-space:pre-wrap;line-height:1.6;"><?= htmlspecialchars($result['pub_key']) ?></pre>
            <div style="font-size:.75rem;color:var(--silver);text-transform:uppercase;letter-spacing:.08em;margin:.8rem 0 .5rem;">Private Key <span style="color:#f87171;font-size:.7rem;">(Rahasia — jangan dibagikan!)</span></div>
            <pre id="rsa-priv" style="font-family:var(--ff-mono);font-size:.72rem;color:#a0aec0;word-break:break-all;white-space:pre-wrap;line-height:1.6;"><?= htmlspecialchars($result['priv_key']) ?></pre>
        </div>
        <div class="result-detail"><?= htmlspecialchars($result['detail']) ?></div>
    </div>
    <?php endif; ?>
</div>

<!-- Encrypt -->
<div class="card">
    <div class="card-title">🔒 Langkah 2 — Enkripsi dengan Public Key</div>
    <form method="POST" action="?tool=rsa">
        <input type="hidden" name="action" value="encrypt">
        <div class="form-group">
            <label>Teks Plaintext</label>
            <input type="text" name="plaintext" placeholder="Pesan yang akan dienkripsi" value="<?= ($action==='encrypt') ? htmlspecialchars($_POST['plaintext']??'') : '' ?>">
        </div>
        <div class="form-group">
            <label>Kunci Publik (PEM)</label>
            <textarea name="pub_key" placeholder="Paste kunci publik PEM di sini..."><?= ($action==='encrypt') ? htmlspecialchars($_POST['pub_key']??'') : htmlspecialchars($_SESSION['rsa_pub'] ?? '') ?></textarea>
        </div>
        <div class="btn-group">
            <button type="submit" class="btn btn-primary">🔒 Enkripsi RSA</button>
        </div>
    </form>
    <?php if ($action === 'encrypt'): ?>
        <?php if ($error): ?><div class="error-box">⚠ <?= htmlspecialchars($error) ?></div><?php endif; ?>
        <?php if ($result): ?>
        <div class="result-box">
            <div class="result-header">
                <span class="result-label"><?= htmlspecialchars($result['label']) ?></span>
                <button class="copy-btn" onclick="copyText('rsa-enc-out')">📋 Salin</button>
            </div>
            <div class="result-value" id="rsa-enc-out"><?= htmlspecialchars($result['value']) ?></div>
            <div class="result-detail"><?= htmlspecialchars($result['detail']) ?></div>
        </div>
        <?php endif; ?>
    <?php endif; ?>
</div>

<!-- Decrypt -->
<div class="card">
    <div class="card-title">🔓 Langkah 3 — Dekripsi dengan Private Key</div>
    <form method="POST" action="?tool=rsa">
        <input type="hidden" name="action" value="decrypt">
        <div class="form-group">
            <label>Ciphertext (Base64)</label>
            <textarea name="cipher" placeholder="Paste ciphertext Base64 di sini..."><?= ($action==='decrypt') ? htmlspecialchars($_POST['cipher']??'') : '' ?></textarea>
        </div>
        <div class="form-group">
            <label>Kunci Privat (PEM)</label>
            <textarea name="priv_key" placeholder="Paste kunci privat PEM di sini..."><?= ($action==='decrypt') ? htmlspecialchars($_POST['priv_key']??'') : htmlspecialchars($_SESSION['rsa_priv'] ?? '') ?></textarea>
        </div>
        <div class="btn-group">
            <button type="submit" class="btn btn-primary">🔓 Dekripsi RSA</button>
        </div>
    </form>
    <?php if ($action === 'decrypt'): ?>
        <?php if ($error): ?><div class="error-box">⚠ <?= htmlspecialchars($error) ?></div><?php endif; ?>
        <?php if ($result): ?>
        <div class="result-box">
            <div class="result-header"><span class="result-label"><?= htmlspecialchars($result['label']) ?></span></div>
            <div class="result-value"><?= htmlspecialchars($result['value']) ?></div>
            <div class="result-detail"><?= htmlspecialchars($result['detail']) ?></div>
        </div>
        <?php endif; ?>
    <?php endif; ?>
</div>

<?php break; case 'signature': ?>
<div class="page-title">
    <h2>Digital Signature</h2>
    <p>Tanda tangani dokumen secara digital dan verifikasi keasliannya.</p>
    <div class="title-line"></div>
</div>

<div class="info-strip">
    💡 Tanda tangan digital menjamin <strong>integritas</strong> dan <strong>autentikasi</strong> dokumen menggunakan RSA + SHA-256.
</div>

<!-- Generate Keys -->
<div class="card">
    <div class="card-title">🔧 Langkah 1 — Buat Keypair Tanda Tangan</div>
    <form method="POST" action="?tool=signature">
        <input type="hidden" name="action" value="generate_keys">
        <div class="btn-group">
            <button type="submit" class="btn btn-primary">🔧 Buat Keypair RSA-2048</button>
        </div>
    </form>
    <?php if ($action === 'generate_keys' && $result): ?>
    <div class="result-box">
        <div class="result-header">
            <span class="result-label"><?= htmlspecialchars($result['label']) ?></span>
        </div>
        <div style="padding:1rem 1.2rem;">
            <div style="font-size:.75rem;color:var(--silver);text-transform:uppercase;letter-spacing:.08em;margin-bottom:.5rem;">Public Key</div>
            <pre style="font-family:var(--ff-mono);font-size:.72rem;color:var(--gold);word-break:break-all;white-space:pre-wrap;line-height:1.5;"><?= htmlspecialchars($result['pub_key']) ?></pre>
            <div style="font-size:.75rem;color:var(--silver);text-transform:uppercase;letter-spacing:.08em;margin:.8rem 0 .5rem;">Private Key</div>
            <pre style="font-family:var(--ff-mono);font-size:.72rem;color:#a0aec0;word-break:break-all;white-space:pre-wrap;line-height:1.5;"><?= htmlspecialchars($result['priv_key']) ?></pre>
        </div>
        <div class="result-detail"><?= htmlspecialchars($result['detail']) ?></div>
    </div>
    <?php endif; ?>
</div>

<!-- Sign -->
<div class="card">
    <div class="card-title">✍️ Langkah 2 — Tanda Tangani Dokumen</div>
    <form method="POST" action="?tool=signature">
        <input type="hidden" name="action" value="sign">
        <div class="form-group">
            <label>Isi Dokumen</label>
            <textarea name="document" placeholder="Isi dokumen yang akan ditandatangani..."><?= ($action==='sign') ? htmlspecialchars($_POST['document']??'') : '' ?></textarea>
        </div>
        <div class="form-group">
            <label>Kunci Privat (PEM)</label>
            <textarea name="priv_key" placeholder="Paste kunci privat PEM di sini..."><?= ($action==='sign') ? htmlspecialchars($_POST['priv_key']??'') : htmlspecialchars($_SESSION['sig_priv'] ?? '') ?></textarea>
        </div>
        <div class="btn-group">
            <button type="submit" class="btn btn-primary">✍️ Tanda Tangani</button>
        </div>
    </form>
    <?php if ($action === 'sign'): ?>
        <?php if ($error): ?><div class="error-box">⚠ <?= htmlspecialchars($error) ?></div><?php endif; ?>
        <?php if ($result): ?>
        <div class="result-box">
            <div class="result-header">
                <span class="result-label"><?= htmlspecialchars($result['label']) ?></span>
                <button class="copy-btn" onclick="copyText('sig-out')">📋 Salin Tanda Tangan</button>
            </div>
            <div class="result-value" id="sig-out"><?= htmlspecialchars($result['value']) ?></div>
            <div class="result-detail">Hash Dokumen: <?= htmlspecialchars($result['doc_hash']) ?></div>
        </div>
        <?php endif; ?>
    <?php endif; ?>
</div>

<!-- Verify -->
<div class="card">
    <div class="card-title">🔍 Langkah 3 — Verifikasi Tanda Tangan</div>
    <form method="POST" action="?tool=signature">
        <input type="hidden" name="action" value="verify">
        <div class="form-group">
            <label>Isi Dokumen (Asli)</label>
            <textarea name="document" placeholder="Isi dokumen asli yang diklaim..."><?= ($action==='verify') ? htmlspecialchars($_POST['document']??'') : '' ?></textarea>
        </div>
        <div class="form-group">
            <label>Tanda Tangan (Base64)</label>
            <textarea name="signature" placeholder="Paste tanda tangan Base64 di sini..."><?= ($action==='verify') ? htmlspecialchars($_POST['signature']??'') : '' ?></textarea>
        </div>
        <div class="form-group">
            <label>Kunci Publik (PEM)</label>
            <textarea name="pub_key" placeholder="Paste kunci publik PEM di sini..."><?= ($action==='verify') ? htmlspecialchars($_POST['pub_key']??'') : htmlspecialchars($_SESSION['sig_pub'] ?? '') ?></textarea>
        </div>
        <div class="btn-group">
            <button type="submit" class="btn btn-primary">🔍 Verifikasi</button>
        </div>
    </form>
    <?php if ($action === 'verify'): ?>
        <?php if ($error): ?><div class="error-box">⚠ <?= htmlspecialchars($error) ?></div><?php endif; ?>
        <?php if ($result): ?>
        <div class="result-box">
            <div class="result-header">
                <span class="result-label">
                    <?php if ($result['valid']): ?>
                        <span class="badge-valid">✔ VALID</span>
                    <?php else: ?>
                        <span class="badge-invalid">✘ TIDAK VALID</span>
                    <?php endif; ?>
                </span>
            </div>
            <div class="result-value" style="color:<?= $result['valid'] ? '#4ade80' : '#f87171' ?>">
                <?= htmlspecialchars($result['value']) ?>
            </div>
            <div class="result-detail"><?= htmlspecialchars($result['detail']) ?></div>
        </div>
        <?php endif; ?>
    <?php endif; ?>
</div>

<?php endswitch; ?>

</main>
</div><!-- end .wrapper -->

<!-- ══════════════════════════════════════════════════════
     FOOTER
═══════════════════════════════════════════════════════ -->
<footer>
    Abang Malik Syaidar - 231220010
    
</footer>

<script>
// ── COPY TO CLIPBOARD ──────────────────────────────
function copyText(id) {
    const el = document.getElementById(id);
    if (!el) return;
    const text = el.innerText || el.textContent;
    navigator.clipboard.writeText(text).then(() => {
        const btn = event.target;
        const orig = btn.textContent;
        btn.textContent = '✅ Tersalin!';
        btn.style.background = 'rgba(74,222,128,.2)';
        btn.style.borderColor = 'rgba(74,222,128,.4)';
        btn.style.color = '#4ade80';
        setTimeout(() => {
            btn.textContent = orig;
            btn.style.background = '';
            btn.style.borderColor = '';
            btn.style.color = '';
        }, 2000);
    });
}
</script>
</body>
</html>