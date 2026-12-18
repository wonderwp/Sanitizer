<?php

namespace WonderWp\Component\Sanitizer;

use WonderWp\Component\DependencyInjection\SingletonInterface;
use WonderWp\Component\DependencyInjection\SingletonTrait;

class Sanitizer implements SingletonInterface
{
    use SingletonTrait {
        SingletonTrait::buildInstance as createInstance;
    }

    public static function sanitizeText($data): string
    {
        // The default WordPress sanitization function
        $data = sanitize_text_field($data);
        // We also need to convert special characters to HTML entities
        // because the sanitize_text_field function does not do it and it can be subject to XSS attacks
        $data = htmlspecialchars($data, ENT_QUOTES, get_option('blog_charset'));
        return $data;
    }

    public static function sanitizeHtml($data): string
    {
        return wp_kses_post($data);
    }

    public static function sanitizeEmail($data): string
    {
        return sanitize_email($data);
    }

    public static function sanitizeUrl($data): string
    {
        return esc_url($data);
    }

    public static function sanitizeInteger($data): int
    {
        // absint() (abs((int) $data)) returns a float for PHP_INT_MIN, since abs() of the
        // minimum int overflows int range -- that breaks this method's int return type (SAN-003).
        $int = (int) $data;
        return $int === PHP_INT_MIN ? PHP_INT_MAX : abs($int);
    }

    public static function sanitizeFloat($data): float
    {
        return floatval($data);
    }

    public static function sanitizeData(mixed $data): mixed
    {
        if (is_array($data)) {
            $clean = [];
            foreach ($data as $key => $value) {
                if (is_string($key)) {
                    // Array keys are visitor input too (field[<anything>]=...): SAN-001.
                    $key = self::sanitizeText($key);
                    if ($key === '') {
                        continue;
                    }
                }
                $clean[$key] = self::sanitizeData($value);
            }
            return $clean;
        } elseif ($data === null || is_bool($data) || is_object($data)) {
            // D5: is_email()/isUrl() below expect a string. null/bool/objects never come from
            // $_GET/$_POST; return them as-is instead of a Deprecated warning or a TypeError.
            return $data;
        } elseif (is_int($data) || is_float($data)) {
            // Native PHP types never come from $_GET/$_POST (always strings): keep them exactly,
            // instead of e.g. running a negative int through absint() and losing its sign.
            return $data;
        } elseif (is_string($data) && preg_match('/^-?(?:0|[1-9]\d*)$/', $data) === 1) {
            // Canonical integer string only (no leading zero, no "+", no exponent): keep the sign
            // and don't silently drop data that doesn't round-trip (SAN-003). Out of int range:
            // leave it as text rather than silently clamping it.
            $int = filter_var($data, FILTER_VALIDATE_INT);
            return $int === false ? self::sanitizeText($data) : $int;
        } elseif (is_string($data) && preg_match('/^-?(?:0|[1-9]\d*)\.\d+$/', $data) === 1) {
            // Canonical decimal string only: same rule as above, applied to the decimal point.
            return (float) $data;
        } elseif (is_string($data) && is_email($data)) {
            return self::sanitizeEmail($data);
        } elseif (is_string($data) && self::isUrl($data)) {
            return self::sanitizeUrl($data);
        } elseif (is_string($data)) {
            return self::sanitizeText($data);
        } else {
            // We couldn't find a proposer sanitization method, so we leave the data as is
            return $data;
        }
    }

    public function sanitize(mixed $data): mixed
    {
        return self::sanitizeData($data);
    }

    protected static function isUrl($url): bool
    {
        // Linear: only absolute http(s) URLs are treated as URLs. The former expression had a
        // nested quantifier ("([\/\w \.-]*)*") that backtracks catastrophically on plain text
        // that merely contains a dot (SAN-002), and took "readme.txt" for a domain name.
        return is_string($url)
            && preg_match('#^https?://#i', $url) === 1
            && filter_var($url, FILTER_VALIDATE_URL) !== false;
    }

}
