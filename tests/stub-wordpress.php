<?php

declare(strict_types=1);

namespace {
    if (PHP_SAPI !== 'cli') {
        exit;
    }

    if (!function_exists('sanitize_text_field')) {
        function sanitize_text_field($str)
        {
            $str = (string) $str;
            // Mirrors enough of WordPress's own sanitize_text_field()/_sanitize_text_fields() for
            // tests to mean something: a lone "<" that doesn't open a real tag becomes "&lt;"
            // (wp_pre_kses_less_than()) before tags are stripped, and whitespace collapses.
            $str = preg_replace('/<(?![a-zA-Z\/!])/', '&lt;', $str);
            $str = strip_tags($str);
            $str = trim(preg_replace('/[\r\n\t ]+/', ' ', $str));
            return $str;
        }
    }

    if (!function_exists('sanitize_textarea_field')) {
        function sanitize_textarea_field($str)
        {
            // Like sanitize_text_field(), but keeps line breaks.
            return trim((string) $str);
        }
    }

    if (!function_exists('wp_kses_post')) {
        function wp_kses_post($data)
        {
            return (string) $data;
        }
    }

    if (!function_exists('sanitize_email')) {
        function sanitize_email($email)
        {
            return filter_var((string) $email, FILTER_SANITIZE_EMAIL) ?: '';
        }
    }

    if (!function_exists('esc_url')) {
        function esc_url($url)
        {
            // Minimal stand-in for WordPress's *display*-context escaping, so a test can tell
            // sanitizeUrl()'s switch to sanitize_url() (storage context, SAN-004) apart from it.
            return str_replace(['&', "'"], ['&#038;', '&#039;'], (string) $url);
        }
    }

    if (!function_exists('sanitize_url')) {
        function sanitize_url($url, $protocols = null)
        {
            // *Storage*-context esc_url(): no &#038;/&#039; display-encoding.
            return (string) $url;
        }
    }

    if (!function_exists('absint')) {
        function absint($value)
        {
            return abs((int) $value);
        }
    }

    if (!function_exists('is_email')) {
        function is_email($email)
        {
            return (bool) filter_var((string) $email, FILTER_VALIDATE_EMAIL);
        }
    }

    if (!function_exists('get_option')) {
        function get_option($option, $default = false)
        {
            if ($option === 'blog_charset') {
                return 'UTF-8';
            }

            return $default;
        }
    }
}
