<?php

namespace WonderWp\Component\Sanitizer\Tests\Unit;

use WonderWp\Component\Sanitizer\Sanitizer;

use PHPUnit\Framework\TestCase;

class SanitizerLateBindingFixture extends Sanitizer
{
    public static function sanitizeText($data): string
    {
        return 'OVERRIDDEN';
    }
}

class SanitizerTest extends TestCase
{

    public function testSanitizeText()
    {
        $data = "This is <b>bold</b> text";
        $this->assertEquals("This is bold text", Sanitizer::sanitizeText($data));
    }

    public function testSanitizeHtml()
    {
        $data = "<p>This is <b>bold</b> text</p>";
        $this->assertEquals("<p>This is <b>bold</b> text</p>", Sanitizer::sanitizeHtml($data));
    }

    public function testSanitizeEmail()
    {
        $data = "john@example.com";
        $this->assertEquals("john@example.com", Sanitizer::sanitizeEmail($data));
    }

    public function testSanitizeUrl()
    {
        $data = "http://example.com";
        $this->assertEquals("http://example.com", Sanitizer::sanitizeUrl($data));
    }

    public function testSanitizeInteger()
    {
        $data = "123";
        $this->assertEquals(123, Sanitizer::sanitizeInteger($data));
    }

    public function testSanitizeFloat()
    {
        $data = "3.14";
        $this->assertEquals(3.14, Sanitizer::sanitizeFloat($data));
    }

    public function testSanitizeData()
    {
        $data = [
            'name'       => '<script>alert("XSS attack")</script>',
            'email'      => 'john.doe@example.com',
            'url'        => 'https://example.com/',
            'age'        => 30,
            'salary'     => 10000.50,
            'lat'        => '48.8566',
            'lng'        => '2.3522',
            'address'    => [
                'street' => '<script>alert("XSS attack")</script>',
                'city'   => '<b>New York</b>',
                'state'  => 'NY',
                'zip'    => '10001'
            ],
            'phone'      => '+1 (555) 555-5555',
            'malicious1' => 'o\" onmouseover=\"alert(1)',
            'malicious2' => 'o"+onmouseover%3D"alert%281%29'
        ];

        $sanitizedData = Sanitizer::sanitizeData($data);

        $this->assertEquals('john.doe@example.com', $sanitizedData['email']);
        $this->assertEquals('https://example.com/', $sanitizedData['url']);
        $this->assertEquals(30, $sanitizedData['age']);
        $this->assertEquals(10000.5, $sanitizedData['salary']);
        $this->assertEquals('+1 (555) 555-5555', $sanitizedData['phone']);

        $this->assertEquals('New York', $sanitizedData['address']['city']);
        $this->assertEquals('NY', $sanitizedData['address']['state']);
        $this->assertSame(10001, $sanitizedData['address']['zip']);

        $this->assertSame(48.8566, $sanitizedData['lat']);
        $this->assertSame(2.3522, $sanitizedData['lng']);

        // XSS: tags are stripped by sanitizeText(); it no longer HTML-encodes the rest (SAN-004):
        // escaping is the renderer's job now (esc_html()/esc_attr()).
        $this->assertStringNotContainsString('<script>', $sanitizedData['name']);
        $this->assertStringNotContainsString('<script>', $sanitizedData['address']['street']);
        $this->assertStringContainsString('"', $sanitizedData['malicious1']);
        $this->assertStringNotContainsString('<', $sanitizedData['malicious2']);
    }

    public function testSanitizeDataWithActionEditpost()
    {
        $data = [
            '_wpnonce' => '63d16f5e1e',
            '_wp_http_referer' => '/wp/wp-admin/post.php?post=1&action=edit',
            'user_ID' => 1,
            'action' => 'editpost',
            'originalaction' => 'editpost',
            'post_type' => 'post',
            'original_post_status' => 'publish',
            'post_ID' => 9217,
            'meta-box-order-nonce' => '0977cc44da',
            'closedpostboxesnonce' => 'e35d35dced',
            'samplepermalinknonce' => '02c7d2b556',
            'seopanel' => [
                'title' => '',
                'desc'  => '',
                'classes' => '',
                'jsclass' => '',
            ],
            'test_lat' => '43.464276',
            'test_lng' => '3.46911',
            'test_popin_offset' => '50,35',
            'post_mime_type' => '',
            'ID' => 1,
            'post_author' => 1,
            'post_status' => 'publish',
            'comment_status' => 'closed',
            'ping_status' => 'closed',
        ];
        $sanitizedData = Sanitizer::sanitizeData($data);
        $this->assertEquals('43.464276', $sanitizedData['test_lat']);
        $this->assertEquals('3.46911', $sanitizedData['test_lng']);
    }

    public function testSanitizeDataStripsScriptTagsFromNestedStrings(): void
    {
        $out = Sanitizer::sanitizeData([
            'bio' => '<script>alert(1)</script>Hello',
            'nested' => ['note' => '<img src=x onerror=alert(1)>ok'],
        ]);
        $this->assertStringNotContainsString('<script>', $out['bio']);
        $this->assertStringContainsString('Hello', $out['bio']);
    }

    public function testSanitizeDataTreatsNumericStringWithDecimalAsFloat(): void
    {
        $this->assertSame(1.5, Sanitizer::sanitizeData('1.5'));
        $this->assertSame(2, Sanitizer::sanitizeData('2'));
    }

    public function testInstanceSanitizeDelegatesToSanitizeData(): void
    {
        $sanitizer = Sanitizer::getInstance();
        $this->assertSame(42, $sanitizer->sanitize('42'));
    }

    public function testSanitizeDataSanitizesArrayKeys(): void
    {
        $out = Sanitizer::sanitizeData([
            '"><img src=x onerror=alert(1)>' => 'v',
            'en_IE' => 'w',
            0 => ['<b>k</b>' => 1],
        ]);

        // sanitizeText() strips tags (no "<" survives, so no new tag can open from a key); since
        // SAN-004/D2 it no longer HTML-encodes the rest, same "escape at render" contract as any
        // other value -- a lone "\"" or ">" is inert without a tag and is left to the renderer.
        foreach (array_keys($out) as $key) {
            $this->assertStringNotContainsString('<', (string) $key);
        }
        $this->assertArrayHasKey('en_IE', $out);
        $this->assertArrayHasKey(0, $out);
        foreach (array_keys($out[0]) as $nestedKey) {
            $this->assertStringNotContainsString('<', (string) $nestedKey);
        }
    }

    public function testSanitizeDataDoesNotThrowOnObjects(): void
    {
        $object = new \DateTimeImmutable();
        $this->assertSame($object, Sanitizer::sanitizeData($object));
    }

    public function testSanitizeDataReturnsNullAndBooleansUnchanged(): void
    {
        $this->assertNull(Sanitizer::sanitizeData(null));
        $this->assertTrue(Sanitizer::sanitizeData(true));
        $this->assertFalse(Sanitizer::sanitizeData(false));
    }

    public function testUrlDetectionDoesNotBacktrack(): void
    {
        $value = 'a.bc/' . str_repeat('a', 20) . '!';
        $method = new \ReflectionMethod(Sanitizer::class, 'isUrl');
        preg_match('//', ''); // reset preg_last_error()
        $method->invoke(null, $value);
        $this->assertSame(PREG_NO_ERROR, preg_last_error());
    }

    public function testPlainWordWithADotStaysText(): void
    {
        $this->assertSame('readme.txt', Sanitizer::sanitizeData('readme.txt'));
        $this->assertSame('example.com', Sanitizer::sanitizeData('example.com'));
    }

    public function testAbsoluteHttpUrlIsRecognizedEvenWithQueryParameters(): void
    {
        $method = new \ReflectionMethod(Sanitizer::class, 'isUrl');
        $this->assertTrue($method->invoke(null, 'https://Example.com/?a=1&b=2'));
    }

    public function testJavascriptLinkIsNeverTreatedAsUrl(): void
    {
        $method = new \ReflectionMethod(Sanitizer::class, 'isUrl');
        $this->assertFalse($method->invoke(null, 'javascript:alert(1)'));
    }

    public function testSanitizeDataKeepsSignAndLeadingZeros(): void
    {
        $this->assertSame(-5, Sanitizer::sanitizeData('-5'));
        $this->assertSame('0612345678', Sanitizer::sanitizeData('0612345678'));
        $this->assertSame('01000', Sanitizer::sanitizeData('01000'));
        $this->assertSame(1.5, Sanitizer::sanitizeData('1.5'));
        $this->assertSame(2, Sanitizer::sanitizeData('2'));
    }

    public function testSanitizeDataLeavesNonCanonicalNumericStringsAsText(): void
    {
        $this->assertSame('+1.5', Sanitizer::sanitizeData('+1.5'));
        $this->assertSame('1e5', Sanitizer::sanitizeData('1e5'));
        $this->assertSame('007', Sanitizer::sanitizeData('007'));
    }

    public function testSanitizeDataKeepsNativeIntAndFloatAsIs(): void
    {
        $this->assertSame(-5, Sanitizer::sanitizeData(-5));
        $this->assertSame(-3.5, Sanitizer::sanitizeData(-3.5));
    }

    public function testSanitizeIntegerDoesNotThrowOnIntMin(): void
    {
        $this->assertSame(PHP_INT_MAX, Sanitizer::sanitizeInteger('-9223372036854775808'));
    }

    public function testSanitizeTextNoLongerEncodesForHtml(): void
    {
        $this->assertSame('Tom & Jerry', Sanitizer::sanitizeText('Tom & Jerry'));
        $this->assertSame("O'Brien", Sanitizer::sanitizeText("O'Brien"));
        $this->assertSame('Say "hi"', Sanitizer::sanitizeText('Say "hi"'));
    }

    public function testSanitizeUrlUsesStorageFunctionNotDisplayEscaping(): void
    {
        $this->assertSame(
            'https://example.com/?a=1&b=2',
            Sanitizer::sanitizeUrl('https://example.com/?a=1&b=2')
        );
    }

    public function testSanitizeTextarea(): void
    {
        $this->assertSame(
            "line 1\nline 2",
            Sanitizer::sanitizeTextarea("line 1\nline 2")
        );
    }

    public function testSanitizeTextKeepsBackslashes(): void
    {
        // Guard (SAN-005): this package must never call wp_unslash()/stripslashes() itself --
        // that would erase backslashes the visitor actually typed, instead of the magic-quotes
        // ones WordPress adds. The contract belongs to wonderwp/http-foundation's Request.
        $this->assertSame('C:\\temp', Sanitizer::sanitizeText('C:\\temp'));
    }

    public function testSanitizeDataUsesLateStaticBindingForOverrides(): void
    {
        // D6: sanitizeData()/sanitize() called sanitizeText()/isUrl() via self::, so a subclass
        // overriding either had no effect. Should use static:: instead.
        $out = SanitizerLateBindingFixture::sanitizeData('hello');
        $this->assertSame('OVERRIDDEN', $out);
    }

    public function testCreateInstanceAliasIsNoLongerPublic(): void
    {
        // D6: `createInstance` was an alias for SingletonTrait::buildInstance() that nothing
        // in the framework or in the Wonderful sites calls; a public alias nobody uses is dead
        // API surface.
        $this->assertFalse(method_exists(Sanitizer::class, 'createInstance'));
    }

    public function testInitPhpExitsImmediatelyWithoutAbspath(): void
    {
        // SAN-006: when vendor/ is served by the web server, init.php must not reach
        // add_action() (undefined outside WordPress) and leak the server path in a fatal error.
        $initFile = dirname(__DIR__, 2) . '/init.php';
        $output = shell_exec(
            escapeshellarg(PHP_BINARY) . ' -r ' . escapeshellarg('require ' . var_export($initFile, true) . ';') . ' 2>&1'
        );
        $this->assertSame('', trim((string) $output));
    }
}
