<?php

declare(strict_types=1);

namespace Safwatech\Otp\Tests;

use PHPUnit\Framework\TestCase;
use Safwatech\Otp\Webhooks;

final class WebhooksTest extends TestCase
{
    private const SECRET = 'topsecret';

    private static function sign(int $ts, string $body): string
    {
        return hash_hmac('sha256', $ts . '.' . $body, self::SECRET);
    }

    public function testValidSignaturePasses(): void
    {
        $body = '{"event":"otp.sent"}';
        $ts = time();
        $this->assertTrue(Webhooks::verify($body, self::SECRET, 'v1=' . self::sign($ts, $body), (string) $ts));
    }

    public function testStaleTimestampRejected(): void
    {
        $body = '{}';
        $ts = time() - 10000;
        $this->assertFalse(Webhooks::verify($body, self::SECRET, 'v1=' . self::sign($ts, $body), (string) $ts));
    }

    public function testTamperedBodyRejected(): void
    {
        $body = '{"event":"otp.sent"}';
        $ts = time();
        $this->assertFalse(Webhooks::verify('{"event":"otp.failed"}', self::SECRET, 'v1=' . self::sign($ts, $body), (string) $ts));
    }

    public function testMissingV1SegmentRejected(): void
    {
        $body = '{}';
        $ts = time();
        $this->assertFalse(Webhooks::verify($body, self::SECRET, self::sign($ts, $body), (string) $ts));
    }

    public function testBadTimestampHeaderRejected(): void
    {
        $this->assertFalse(Webhooks::verify('{}', self::SECRET, 'v1=deadbeef', 'not-a-number'));
        $this->assertFalse(Webhooks::verify('{}', self::SECRET, 'v1=deadbeef', ''));
    }

    public function testExtraSignaturePartsTolerated(): void
    {
        $body = '{}';
        $ts = time();
        $sig = 'v0=legacy, v1=' . self::sign($ts, $body);
        $this->assertTrue(Webhooks::verify($body, self::SECRET, $sig, (string) $ts));
    }
}
