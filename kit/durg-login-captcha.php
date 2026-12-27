<?php

// KIT_VERSION="2026-11-16.46"

/*
 * DURG-FW login CAPTCHA: alphanumeric image, generated on the firewall.
 *
 * No GD, no fonts, no external service. The characters are drawn as stroke
 * paths in an inline SVG (no <text> element, so the answer is not readable
 * from the page source), each character rotated, scaled and shifted at random,
 * with every point jittered and crossing noise lines and dots added.
 *
 * Alphabet: capital letters A-Z and digits 0-9, 6 characters. The check is not
 * case sensitive (the image shows capitals only). A zero is drawn with a slash.
 *
 * Honest limit: this stops casual scripts, not an attacker with an OCR tool.
 * The control that stops guessing is the lockout after failed logins and the
 * connection rate limit; MFA is the control for stolen passwords.
 */

namespace OPNsense\Durg;

class LoginCaptcha
{
    const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
    const LENGTH = 6;
    const WIDTH = 270;
    const HEIGHT = 84;

    /* stroke font on a 4 x 6 grid, y down; strokes separated by ';' */
    private static $glyphs = [
        'A' => '0,6 2,0 4,6;1,4 3,4',
        'B' => '0,0 0,6 3,6 4,5 4,4 3,3 0,3;0,0 3,0 4,1 4,2 3,3',
        'C' => '4,1 3,0 1,0 0,1 0,5 1,6 3,6 4,5',
        'D' => '0,0 0,6 2,6 4,4 4,2 2,0 0,0',
        'E' => '4,0 0,0 0,6 4,6;0,3 3,3',
        'F' => '4,0 0,0 0,6;0,3 3,3',
        'G' => '4,1 3,0 1,0 0,1 0,5 1,6 3,6 4,5 4,3 2,3',
        'H' => '0,0 0,6;4,0 4,6;0,3 4,3',
        'I' => '1,0 3,0;2,0 2,6;1,6 3,6',
        'J' => '4,0 4,5 3,6 1,6 0,5',
        'K' => '0,0 0,6;4,0 0,3 4,6',
        'L' => '0,0 0,6 4,6',
        'M' => '0,6 0,0 2,3 4,0 4,6',
        'N' => '0,6 0,0 4,6 4,0',
        'O' => '1,0 3,0 4,1 4,5 3,6 1,6 0,5 0,1 1,0',
        'P' => '0,6 0,0 3,0 4,1 4,2 3,3 0,3',
        'Q' => '1,0 3,0 4,1 4,5 3,6 1,6 0,5 0,1 1,0;2,4 4,6',
        'R' => '0,6 0,0 3,0 4,1 4,2 3,3 0,3;2,3 4,6',
        'S' => '4,1 3,0 1,0 0,1 0,2 1,3 3,3 4,4 4,5 3,6 1,6 0,5',
        'T' => '0,0 4,0;2,0 2,6',
        'U' => '0,0 0,5 1,6 3,6 4,5 4,0',
        'V' => '0,0 2,6 4,0',
        'W' => '0,0 1,6 2,3 3,6 4,0',
        'X' => '0,0 4,6;4,0 0,6',
        'Y' => '0,0 2,3 4,0;2,3 2,6',
        'Z' => '0,0 4,0 0,6 4,6',
        '0' => '1,0 3,0 4,1 4,5 3,6 1,6 0,5 0,1 1,0;1,5 3,1',
        '1' => '1,1 2,0 2,6;1,6 3,6',
        '2' => '0,1 1,0 3,0 4,1 4,2 0,6 4,6',
        '3' => '0,1 1,0 3,0 4,1 4,2 3,3 1,3;3,3 4,4 4,5 3,6 1,6 0,5',
        '4' => '3,6 3,0 0,4 4,4',
        '5' => '4,0 0,0 0,3 3,3 4,4 4,5 3,6 1,6 0,5',
        '6' => '3,0 1,0 0,1 0,5 1,6 3,6 4,5 4,4 3,3 0,3',
        '7' => '0,0 4,0 1,6',
        '8' => '1,0 3,0 4,1 4,2 3,3 1,3 0,2 0,1 1,0;1,3 0,4 0,5 1,6 3,6 4,5 4,4 3,3',
        '9' => '1,6 3,6 4,5 4,1 3,0 1,0 0,1 0,2 1,3 4,3',
    ];

    /* random float in [min, max] */
    private static function rnd($min, $max)
    {
        return $min + (random_int(0, 100000) / 100000.0) * ($max - $min);
    }

    /** a new random code of LENGTH characters */
    public static function newCode()
    {
        $code = '';
        $max = strlen(self::ALPHABET) - 1;
        for ($i = 0; $i < self::LENGTH; ++$i) {
            $code .= self::ALPHABET[random_int(0, $max)];
        }
        return $code;
    }

    /**
     * Compare what the user typed with the stored code. The input is trimmed
     * and upper-cased; anything but exactly LENGTH letters or digits fails.
     */
    public static function check($input, $code)
    {
        if (!is_string($input) || !is_string($code)) {
            return false;
        }
        $input = strtoupper(trim($input));
        if (!preg_match('/^[A-Z0-9]{' . self::LENGTH . '}$/', $input)) {
            return false;
        }
        if (!preg_match('/^[A-Z0-9]{' . self::LENGTH . '}$/', $code)) {
            return false;
        }
        return hash_equals($code, $input);
    }

    /** the inline SVG for a code; contains only numbers, path data and fixed text */
    public static function svg($code)
    {
        $w = self::WIDTH;
        $h = self::HEIGHT;
        $out = '<svg xmlns="http://www.w3.org/2000/svg" width="' . $w . '" height="' . $h . '" viewBox="0 0 ' . $w . ' ' . $h
            . '" role="img" aria-label="Verification image">';
        $out .= '<rect width="' . $w . '" height="' . $h . '" fill="#eef1f5"/>';

        /* background noise first, so the characters stay readable on top */
        for ($i = 0; $i < 18; ++$i) {
            $out .= '<circle cx="' . round(self::rnd(2, $w - 2), 1) . '" cy="' . round(self::rnd(2, $h - 2), 1)
                . '" r="' . round(self::rnd(0.8, 2.2), 1) . '" fill="#9aa5b4"/>';
        }

        $n = strlen($code);
        $cell = ($w - 20) / $n;
        for ($i = 0; $i < $n; ++$i) {
            $ch = $code[$i];
            if (!isset(self::$glyphs[$ch])) {
                continue;
            }
            $cx = 10 + $cell * ($i + 0.5) + self::rnd(-4, 4);
            $cy = $h / 2 + self::rnd(-7, 7);
            $sc = self::rnd(6.4, 8.4);
            $ang = deg2rad(self::rnd(-22, 22));
            $cos = cos($ang);
            $sin = sin($ang);
            $d = '';
            foreach (explode(';', self::$glyphs[$ch]) as $stroke) {
                $first = true;
                foreach (explode(' ', $stroke) as $pt) {
                    list($gx, $gy) = explode(',', $pt);
                    $x = ((float)$gx - 2 + self::rnd(-0.28, 0.28)) * $sc;
                    $y = ((float)$gy - 3 + self::rnd(-0.28, 0.28)) * $sc;
                    $rx = $x * $cos - $y * $sin + $cx;
                    $ry = $x * $sin + $y * $cos + $cy;
                    $d .= ($first ? 'M' : 'L') . round($rx, 1) . ' ' . round($ry, 1) . ' ';
                    $first = false;
                }
            }
            $colors = ['#1d2a3a', '#2b3d52', '#3a2a44', '#1f3b34'];
            $out .= '<path d="' . trim($d) . '" fill="none" stroke="' . $colors[random_int(0, 3)]
                . '" stroke-width="' . round(self::rnd(2.3, 3.1), 1) . '" stroke-linecap="round" stroke-linejoin="round"/>';
        }

        /* crossing curves over the characters */
        for ($i = 0; $i < 5; ++$i) {
            $out .= '<path d="M' . round(self::rnd(0, 30), 1) . ' ' . round(self::rnd(5, $h - 5), 1)
                . ' Q' . round(self::rnd(80, $w - 80), 1) . ' ' . round(self::rnd(-10, $h + 10), 1)
                . ' ' . round(self::rnd($w - 30, $w), 1) . ' ' . round(self::rnd(5, $h - 5), 1)
                . '" fill="none" stroke="#6b7a8f" stroke-width="' . round(self::rnd(1.0, 1.8), 1) . '"/>';
        }
        return $out . '</svg>';
    }

    /** @return array [code, svg] */
    public static function generate()
    {
        $code = self::newCode();
        return [$code, self::svg($code)];
    }
}
