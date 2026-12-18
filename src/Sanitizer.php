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
        return absint($data);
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
        } elseif (is_numeric($data)) {
            // Fix: Check if numeric string contains decimal point to detect floats
            // is_float() only returns true for PHP float types, not numeric strings
            // Use regex to ensure we only match numeric strings with decimal points (not any string with a period)
            // Pattern matches: "123.45", "-123.45", ".5", "5.", "123.45e10" etc.
            $shouldTreatAsFloat = is_float($data) || (is_string($data) && preg_match('/^-?(\d+\.\d*|\.\d+)/', $data));
            return $shouldTreatAsFloat ? self::sanitizeFloat($data) : self::sanitizeInteger($data);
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
