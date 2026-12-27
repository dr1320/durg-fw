<?php
// KIT_VERSION="2026-11-16.46"
/*
 * DURG-FW image sanitiser (installed as OPNsense\Durg\ImageSanitizer).
 *
 * The logo upload used getimagesize(), which reads only the header, so a file
 * that starts like a GIF/PNG/JPEG and carries anything after it was accepted
 * and stored in config.xml as it came. The core image has no PHP GD, so this
 * rewrites the file structure instead of re-encoding it:
 *   PNG  - every chunk checked (length, CRC); only the chunks needed to draw
 *          the picture are kept; the pixel stream is decompressed (bounded)
 *          and written again as one clean IDAT; nothing after IEND survives.
 *   JPEG - markers walked; comments and APPn segments dropped (Adobe colour
 *          marker kept); nothing after EOI survives.
 *   GIF  - blocks walked; comment and application extensions dropped;
 *          nothing after the trailer survives.
 * clean() returns the rewritten bytes, or false for anything damaged,
 * unsupported or larger than $max_px in either direction.
 */

namespace OPNsense\Durg;

class ImageSanitizer
{
    const MAX_BYTES = 4194304;

    public static function clean($data, $max_px = 1000)
    {
        if (!is_string($data) || strlen($data) < 16 || strlen($data) > self::MAX_BYTES) {
            return false;
        }
        $max_px = max(16, min(4096, (int)$max_px));
        if (strncmp($data, "\x89PNG\r\n\x1a\n", 8) === 0) {
            $out = self::png($data, $max_px);
        } elseif (strncmp($data, "\xff\xd8", 2) === 0) {
            $out = self::jpeg($data, $max_px);
        } elseif (strncmp($data, 'GIF87a', 6) === 0 || strncmp($data, 'GIF89a', 6) === 0) {
            $out = self::gif($data, $max_px);
        } else {
            return false;
        }
        if ($out === false) {
            return false;
        }
        /* the stock parser must agree with what we wrote */
        $info = @getimagesizefromstring($out);
        if (
            $info === false || $info[0] < 1 || $info[1] < 1 || $info[0] > $max_px || $info[1] > $max_px ||
            !in_array($info[2], [IMAGETYPE_GIF, IMAGETYPE_JPEG, IMAGETYPE_PNG], true)
        ) {
            return false;
        }
        return $out;
    }

    private static function u32($s)
    {
        return unpack('N', $s)[1];
    }

    private static function png($d, $max)
    {
        $len = strlen($d);
        $pos = 8;
        $out = substr($d, 0, 8);
        $first = true;
        $w = $h = 0;
        $idat = '';
        $idat_at = null;
        $keep = ['IHDR', 'PLTE', 'tRNS', 'gAMA', 'cHRM', 'sRGB', 'sBIT', 'bKGD', 'pHYs'];
        while ($pos + 12 <= $len) {
            $n = self::u32(substr($d, $pos, 4));
            $type = substr($d, $pos + 4, 4);
            if ($n > 0x7fffffff || $pos + 12 + $n > $len || !preg_match('/^[A-Za-z]{4}$/', $type)) {
                return false;
            }
            $body = substr($d, $pos + 8, $n);
            if (self::u32(substr($d, $pos + 8 + $n, 4)) !== (crc32($type . $body) & 0xffffffff)) {
                return false;
            }
            if ($first) {
                if ($type !== 'IHDR' || $n !== 13) {
                    return false;
                }
                $w = self::u32(substr($body, 0, 4));
                $h = self::u32(substr($body, 4, 4));
                if ($w < 1 || $h < 1 || $w > $max || $h > $max) {
                    return false;
                }
                $first = false;
            } elseif ($type === 'IHDR') {
                return false;
            }
            if ($type === 'IDAT') {
                if (strlen($idat) + $n > self::MAX_BYTES) {
                    return false;
                }
                $idat .= $body;
                if ($idat_at === null) {
                    $idat_at = strlen($out);
                    $out .= "\0IDAT-HERE"; /* placeholder, replaced below */
                }
            } elseif (in_array($type, $keep, true)) {
                $out .= substr($d, $pos, 12 + $n);
            }
            $pos += 12 + $n;
            if ($type === 'IEND') {
                if ($n !== 0 || $idat === '' || $idat_at === null) {
                    return false;
                }
                /* pixel stream: bounded decompress, then one clean IDAT */
                $limit = (int)($h * ($w * 8 + 1) * 2) + 1024;
                $raw = @gzuncompress($idat, $limit);
                if ($raw === false || $raw === '') {
                    return false;
                }
                $z = gzcompress($raw, 9);
                if ($z === false) {
                    return false;
                }
                $chunk = pack('N', strlen($z)) . 'IDAT' . $z . pack('N', crc32('IDAT' . $z) & 0xffffffff);
                $out = substr($out, 0, $idat_at) . $chunk . substr($out, $idat_at + 10);
                return $out . pack('N', 0) . 'IEND' . pack('N', crc32('IEND') & 0xffffffff);
            }
        }
        return false;
    }

    private static function jpeg($d, $max)
    {
        $len = strlen($d);
        $pos = 2;
        $out = "\xff\xd8";
        $sof = false;
        $sos = false;
        $sof_markers = [0xc0, 0xc1, 0xc2, 0xc3, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb, 0xcd, 0xce, 0xcf];
        while ($pos + 2 <= $len) {
            if ($d[$pos] !== "\xff") {
                return false;
            }
            $m = ord($d[$pos + 1]);
            if ($m === 0xff) {
                $pos++;
                continue;
            }
            if ($m === 0xd9) {
                return ($sof && $sos) ? $out . "\xff\xd9" : false;
            }
            if ($m === 0xd8 || $m === 0x00 || $m === 0x01 || ($m >= 0xd0 && $m <= 0xd7)) {
                return false;
            }
            if ($pos + 4 > $len) {
                return false;
            }
            $l = unpack('n', substr($d, $pos + 2, 2))[1];
            if ($l < 2 || $pos + 2 + $l > $len) {
                return false;
            }
            $seg = substr($d, $pos, 2 + $l);
            if (in_array($m, $sof_markers, true)) {
                if ($sof || $l < 8) {
                    return false;
                }
                $h = unpack('n', substr($seg, 5, 2))[1];
                $w = unpack('n', substr($seg, 7, 2))[1];
                if ($w < 1 || $h < 1 || $w > $max || $h > $max) {
                    return false;
                }
                $sof = true;
                $out .= $seg;
            } elseif ($m === 0xc4 || $m === 0xdb || $m === 0xdd) {
                $out .= $seg;       /* DHT, DQT, DRI */
            } elseif ($m === 0xee && $l === 14 && substr($seg, 4, 5) === 'Adobe') {
                $out .= $seg;       /* colour transform marker */
            } elseif ($m === 0xda) {
                if (!$sof) {
                    return false;
                }
                $out .= $seg;
                $i = $pos + 2 + $l;
                $start = $i;
                while ($i + 1 < $len) {
                    if ($d[$i] === "\xff") {
                        $nx = ord($d[$i + 1]);
                        if ($nx === 0x00 || ($nx >= 0xd0 && $nx <= 0xd7)) {
                            $i += 2;
                            continue;
                        }
                        break;
                    }
                    $i++;
                }
                if ($i + 1 >= $len) {
                    return false;
                }
                $out .= substr($d, $start, $i - $start);
                $sos = true;
                $pos = $i;
                continue;
            }
            /* every other segment (APPn, COM, ...) is dropped */
            $pos += 2 + $l;
        }
        return false;
    }

    /* copy sub-blocks starting at $pos; returns [bytes, next position] or false */
    private static function gif_blocks($d, $pos)
    {
        $len = strlen($d);
        $raw = '';
        while (true) {
            if ($pos >= $len) {
                return false;
            }
            $sz = ord($d[$pos]);
            $raw .= substr($d, $pos, 1 + $sz);
            $pos += 1 + $sz;
            if ($sz === 0) {
                break;
            }
            if ($pos > $len) {
                return false;
            }
        }
        return [$raw, $pos];
    }

    private static function gif($d, $max)
    {
        $len = strlen($d);
        if ($len < 14) {
            return false;
        }
        $w = unpack('v', substr($d, 6, 2))[1];
        $h = unpack('v', substr($d, 8, 2))[1];
        if ($w < 1 || $h < 1 || $w > $max || $h > $max) {
            return false;
        }
        $flags = ord($d[10]);
        $out = substr($d, 0, 13);
        $pos = 13;
        if ($flags & 0x80) {
            $n = 3 * (1 << (($flags & 7) + 1));
            if ($pos + $n > $len) {
                return false;
            }
            $out .= substr($d, $pos, $n);
            $pos += $n;
        }
        $frames = 0;
        while ($pos < $len) {
            $b = ord($d[$pos]);
            if ($b === 0x3b) {
                return $frames > 0 ? $out . "\x3b" : false;
            }
            if ($b === 0x21) {
                if ($pos + 2 > $len) {
                    return false;
                }
                $label = ord($d[$pos + 1]);
                $r = self::gif_blocks($d, $pos + 2);
                if ($r === false) {
                    return false;
                }
                if ($label === 0xf9) {      /* graphic control (frame timing / transparency) only */
                    $out .= "\x21\xf9" . $r[0];
                }
                $pos = $r[1];
            } elseif ($b === 0x2c) {
                if ($pos + 10 > $len || ++$frames > 200) {
                    return false;
                }
                $fl = ord($d[$pos + 9]);
                $desc = substr($d, $pos, 10);
                $pos += 10;
                if ($fl & 0x80) {
                    $n = 3 * (1 << (($fl & 7) + 1));
                    if ($pos + $n > $len) {
                        return false;
                    }
                    $desc .= substr($d, $pos, $n);
                    $pos += $n;
                }
                if ($pos >= $len) {
                    return false;
                }
                $lzw = $d[$pos];
                $r = self::gif_blocks($d, $pos + 1);
                if ($r === false) {
                    return false;
                }
                $out .= $desc . $lzw . $r[0];
                $pos = $r[1];
            } else {
                return false;
            }
        }
        return false;
    }
}
