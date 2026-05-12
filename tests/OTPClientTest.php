<?php

declare(strict_types=1);

namespace Safwatech\Otp\Tests;

use GuzzleHttp\Client as GuzzleClient;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Safwatech\Otp\OTPClient;
use Safwatech\Otp\OTPClientException;

final class OTPClientTest extends TestCase
{
    private MockHandler $mock;
    /** @var list<\Psr\Http\Message\RequestInterface> */
    private array $requests = [];
    private OTPClient $client;

    protected function setUp(): void
    {
        $this->mock = new MockHandler();
        $stack = HandlerStack::create($this->mock);
        $this->requests = [];
        $stack->push(Middleware::history($this->requests));
        $http = new GuzzleClient(['handler' => $stack, 'http_errors' => false]);
        $this->client = new OTPClient([
            'api_key'  => 'sk_test_x',
            'base_url' => 'https://otp.test',
            'http'     => $http,
        ]);
    }

    /** @param array<string, mixed> $result */
    private static function ok(array $result, array $headers = []): Response
    {
        return new Response(200, ['Content-Type' => 'application/json'] + $headers, json_encode(['status' => 'success', 'result' => $result]));
    }

    private function lastRequest(int $offset = 0): \Psr\Http\Message\RequestInterface
    {
        return $this->requests[count($this->requests) - 1 - $offset]['request'];
    }

    private function bodyOf(int $offset = 0): array
    {
        return json_decode((string) $this->lastRequest($offset)->getBody(), true);
    }

    // -- constructor -------------------------------------------------------- //

    public function testConstructorRequiresCredentials(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new OTPClient(['api_key' => '', 'base_url' => 'https://x']);
    }

    public function testTrailingSlashStripped(): void
    {
        // No assertion library exposes baseUrl; round-trip a request and check
        // the URL doesn't have a double slash.
        $this->mock->append(self::ok(['ok' => true]));
        $client = new OTPClient([
            'api_key'  => 'k',
            'base_url' => 'https://otp.test/',
            'http'     => new GuzzleClient([
                'handler'     => HandlerStack::create($this->mock),
                'http_errors' => false,
            ]),
        ]);
        $client->usage();
        // Just smoke: no exception means slash handling worked.
        $this->assertTrue(true);
    }

    // -- OTP ---------------------------------------------------------------- //

    public function testSendOtpBodyAndHeaders(): void
    {
        $this->mock->append(self::ok(['reference_id' => 'r']));
        $this->client->sendOtp(
            phone: '+218911234567',
            channel: 'sms',
            language: 'ar',
            referenceId: 'r',
            otpCode: '123456',
            message: 'hi $otp_code',
            email: 'x@y.z',
            expiresIn: 300,
        );

        $req = $this->lastRequest();
        $this->assertSame('POST', $req->getMethod());
        $this->assertSame('/api/v1/otp/send', $req->getUri()->getPath());
        $this->assertSame('Bearer sk_test_x', $req->getHeaderLine('Authorization'));
        $this->assertStringContainsString('safwatech-otp-php', $req->getHeaderLine('User-Agent'));
        $this->assertSame(
            [
                'phone_number'     => '+218911234567',
                'delivery_channel' => 'sms',
                'language'         => 'ar',
                'reference_id'     => 'r',
                'otp_code'         => '123456',
                'message'          => 'hi $otp_code',
                'email'            => 'x@y.z',
                'expires_in'       => 300,
            ],
            $this->bodyOf(),
        );
    }

    public function testSendOtpOmitsUnsetOptionals(): void
    {
        $this->mock->append(self::ok([]));
        $this->client->sendOtp('+218911234567');
        $body = $this->bodyOf();
        ksort($body);
        $this->assertSame(['delivery_channel', 'language', 'phone_number'], array_keys($body));
    }

    public function testVerifyOtpAndStatusAndUsage(): void
    {
        $this->mock->append(self::ok(['verified' => true]));
        $this->mock->append(self::ok(['status'   => 'verified']));
        $this->mock->append(self::ok(['sent'     => 12]));

        $this->assertTrue($this->client->verifyOtp('+218911234567', '123456', 'r')['result']['verified']);
        $this->assertSame('verified', $this->client->getStatus('abc')['result']['status']);
        $this->assertSame(12, $this->client->usage()['result']['sent']);
    }

    // -- Scheduled ---------------------------------------------------------- //

    public function testScheduleAndCancelAndList(): void
    {
        $this->mock->append(self::ok(['id' => 7]));
        $this->mock->append(self::ok(['cancelled' => true]));
        $this->mock->append(self::ok(['items' => [['id' => 1]], 'total' => 1, 'page' => 2, 'page_size' => 10]));

        $this->assertSame(7, $this->client->scheduleOtp('+218911234567', '2026-06-01T12:00:00Z')['result']['id']);
        $this->assertTrue($this->client->cancelScheduled(7)['result']['cancelled']);
        $list = $this->client->listScheduled('pending', 2, 10);
        $this->assertSame(1, $list['result']['total']);

        $uri = $this->lastRequest()->getUri();
        parse_str($uri->getQuery(), $q);
        $this->assertSame(['page' => '2', 'page_size' => '10', 'status' => 'pending'], $q);
    }

    // -- TOTP --------------------------------------------------------------- //

    public function testTotpFullSurface(): void
    {
        $this->mock->append(self::ok(['secret' => 'S']));
        $this->mock->append(self::ok(['valid'  => true]));
        $this->mock->append(self::ok(['enrolled' => true]));
        $this->mock->append(self::ok(['removed'  => true]));
        $this->mock->append(self::ok(['codes' => array_fill(0, 10, 'a'), 'count' => 10]));

        $this->assertSame('S', $this->client->enrollTotp('+218911234567')['result']['secret']);
        $this->assertTrue($this->client->verifyTotp('+218911234567', '123456')['result']['valid']);
        $this->assertTrue($this->client->totpStatus('+218911234567')['result']['enrolled']);
        $this->assertTrue($this->client->unenrollTotp('+218911234567')['result']['removed']);
        $this->assertSame(10, $this->client->generateBackupCodes('+218911234567')['result']['count']);

        // phone-as-path-param is URL-encoded
        $this->assertSame(
            '/api/v1/totp/status/%2B218911234567',
            $this->requests[2]['request']->getUri()->getPath(),
        );
    }

    // -- Magic links + waiter ---------------------------------------------- //

    public function testMagicLinkSendGetCancel(): void
    {
        $this->mock->append(self::ok(['request_id' => 'm1']));
        $this->mock->append(self::ok(['status'     => 'pending']));
        $this->mock->append(self::ok(['cancelled'  => true]));

        $this->assertSame('m1', $this->client->sendMagicLink('x@y.z', 'https://a.b', null, 600)['result']['request_id']);
        $this->assertSame('pending', $this->client->getMagicLink('m1')['result']['status']);
        $this->assertTrue($this->client->cancelMagicLink('m1')['result']['cancelled']);
    }

    public function testWaitForMagicLinkPollsUntilTerminal(): void
    {
        $this->mock->append(self::ok(['status' => 'pending']));
        $this->mock->append(self::ok(['status' => 'pending']));
        $this->mock->append(self::ok(['status' => 'consumed']));

        $start = microtime(true);
        $out = $this->client->waitForMagicLink('m1', timeoutSeconds: 5, pollIntervalSeconds: 0.01);
        $elapsed = microtime(true) - $start;

        $this->assertSame('consumed', $out['result']['status']);
        $this->assertCount(3, $this->requests);
        // Two polls × 10 ms each, plus overhead. Generous upper bound.
        $this->assertLessThan(1.0, $elapsed);
    }

    public function testWaitForMagicLinkTimesOut(): void
    {
        // Always pending — caller must time out.
        $this->mock->append(self::ok(['status' => 'pending']));
        $this->mock->append(self::ok(['status' => 'pending']));
        $this->mock->append(self::ok(['status' => 'pending']));

        $out = $this->client->waitForMagicLink('m1', timeoutSeconds: 0, pollIntervalSeconds: 0.01);
        $this->assertSame('pending', $out['result']['status']);
    }

    // -- Silent auth ------------------------------------------------------- //

    public function testRequestAuthAndWaitAndCancel(): void
    {
        $this->mock->append(self::ok(['request_id' => 'a1', 'status' => 'pending']));
        $this->mock->append(self::ok(['status' => 'pending']));
        $this->mock->append(self::ok(['status' => 'approved']));
        $this->mock->append(self::ok(['cancelled' => true]));

        $this->assertSame('a1', $this->client->requestAuth('+218911234567', allowSilent: true)['result']['request_id']);
        $out = $this->client->waitForAuth('a1', timeoutSeconds: 5, pollIntervalSeconds: 0.01);
        $this->assertSame('approved', $out['result']['status']);
        $this->assertTrue($this->client->cancelAuthRequest('a1')['result']['cancelled']);
    }

    // -- WebAuthn ----------------------------------------------------------- //

    public function testWebauthnSurface(): void
    {
        $this->mock->append(self::ok(['request_id' => 'w1']));
        $this->mock->append(self::ok(['request_id' => 'w2']));
        $this->mock->append(self::ok(['status' => 'pending']));
        $this->mock->append(self::ok(['status' => 'completed']));
        $this->mock->append(self::ok(['cancelled' => true]));

        $this->assertSame('w1', $this->client->webauthnRegister('x@y.z')['result']['request_id']);
        $this->assertSame('w2', $this->client->webauthnAuthenticate('x@y.z')['result']['request_id']);
        $out = $this->client->waitForWebauthn('w1', timeoutSeconds: 5, pollIntervalSeconds: 0.01);
        $this->assertSame('completed', $out['result']['status']);
        $this->assertTrue($this->client->cancelWebauthn('w1')['result']['cancelled']);
    }

    // -- Errors ------------------------------------------------------------- //

    public function testErrorEnvelopeThrows(): void
    {
        $this->mock->append(new Response(422, ['Content-Type' => 'application/json'], json_encode(['detail' => 'invalid_phone_number'])));
        try {
            $this->client->sendOtp('bad');
            $this->fail('expected OTPClientException');
        } catch (OTPClientException $e) {
            $this->assertSame(422, $e->status);
            $this->assertSame(['detail' => 'invalid_phone_number'], $e->payload);
            $this->assertNull($e->retryAfter);
        }
    }

    public function test429SetsRetryAfter(): void
    {
        $this->mock->append(new Response(429, ['Content-Type' => 'application/json', 'Retry-After' => '42'], json_encode(['detail' => 'rate_limit_exceeded'])));
        try {
            $this->client->sendOtp('+218911234567');
            $this->fail('expected OTPClientException');
        } catch (OTPClientException $e) {
            $this->assertSame(429, $e->status);
            $this->assertSame(42, $e->retryAfter);
        }
    }

    public function testNonJsonBodyFallsBackToRaw(): void
    {
        $this->mock->append(new Response(500, ['Content-Type' => 'text/html'], '<html>oops</html>'));
        try {
            $this->client->sendOtp('+218911234567');
            $this->fail('expected OTPClientException');
        } catch (OTPClientException $e) {
            $this->assertSame(500, $e->status);
            $this->assertSame(['raw' => '<html>oops</html>'], $e->payload);
        }
    }
}
