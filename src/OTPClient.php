<?php

declare(strict_types=1);

namespace Safwatech\Otp;

use GuzzleHttp\Client as GuzzleClient;
use GuzzleHttp\ClientInterface;
use GuzzleHttp\Exception\BadResponseException;
use GuzzleHttp\Exception\GuzzleException;
use JsonException;
use Psr\Http\Message\ResponseInterface;

/**
 * PHP client for the Safwatech OTP / verification HTTP API.
 *
 * Method surface mirrors the Python (`safwatech-otp`) and Node (`@safwatech/otp`)
 * SDKs 1:1 — see those READMEs for parameter docs and response shapes; this
 * client returns the platform's JSON envelope verbatim as `array`.
 *
 * Usage:
 * ```
 *   $client = new \Safwatech\Otp\OTPClient([
 *       'api_key'  => 'sk_test_…',
 *       'base_url' => 'https://otp.safwatech.com.ly',
 *   ]);
 *   $sent = $client->sendOtp('+218911234567', channel: 'sms', referenceId: 'order-42');
 *   if (!empty($sent['result']['otp_code'])) {
 *       $client->verifyOtp('+218911234567', $sent['result']['otp_code'], referenceId: 'order-42');
 *   }
 * ```
 */
final class OTPClient
{
    public const VERSION = '0.1.0';

    private const TERMINAL_MAGIC_LINK = ['consumed', 'expired', 'cancelled'];
    private const TERMINAL_AUTH       = ['approved', 'denied', 'expired', 'cancelled'];
    private const TERMINAL_WEBAUTHN   = ['completed', 'failed', 'expired'];

    private readonly string $apiKey;
    private readonly string $baseUrl;
    private readonly float $timeout;
    private readonly ClientInterface $http;

    /**
     * @param array{api_key: string, base_url: string, timeout?: float, http?: ClientInterface} $opts
     */
    public function __construct(array $opts)
    {
        $apiKey  = $opts['api_key']  ?? '';
        $baseUrl = $opts['base_url'] ?? '';
        if ($apiKey === '') {
            throw new \InvalidArgumentException('api_key is required');
        }
        if ($baseUrl === '') {
            throw new \InvalidArgumentException('base_url is required');
        }
        $this->apiKey  = $apiKey;
        $this->baseUrl = rtrim($baseUrl, '/');
        $this->timeout = (float) ($opts['timeout'] ?? 15.0);
        $this->http    = $opts['http'] ?? new GuzzleClient([
            'http_errors' => false,
            'timeout'     => $this->timeout,
        ]);
    }

    // ====================================================================== //
    //  OTP
    // ====================================================================== //

    public function sendOtp(
        string $phone,
        string $channel = 'push',
        string $language = 'en',
        ?string $referenceId = null,
        ?string $otpCode = null,
        ?string $message = null,
        ?string $email = null,
        ?int $expiresIn = null,
    ): array {
        $body = [
            'phone_number'     => $phone,
            'delivery_channel' => $channel,
            'language'         => $language,
        ];
        if ($referenceId !== null) { $body['reference_id'] = $referenceId; }
        if ($otpCode !== null)     { $body['otp_code']     = $otpCode; }
        if ($message !== null)     { $body['message']      = $message; }
        if ($email !== null)       { $body['email']        = $email; }
        if ($expiresIn !== null)   { $body['expires_in']   = $expiresIn; }

        return $this->request('POST', '/api/v1/otp/send', $body);
    }

    public function verifyOtp(string $phone, string $code, ?string $referenceId = null): array
    {
        $body = ['phone_number' => $phone, 'otp_code' => $code];
        if ($referenceId !== null) { $body['reference_id'] = $referenceId; }

        return $this->request('POST', '/api/v1/otp/verify', $body);
    }

    public function getStatus(string $referenceId): array
    {
        return $this->request('GET', '/api/v1/otp/status/' . rawurlencode($referenceId));
    }

    public function usage(): array
    {
        return $this->request('GET', '/api/v1/usage');
    }

    // ====================================================================== //
    //  Scheduled OTP
    // ====================================================================== //

    public function scheduleOtp(
        string $phone,
        string $scheduledAt,
        string $channel = 'push',
        string $language = 'en',
        ?string $referenceId = null,
    ): array {
        $body = [
            'phone_number'     => $phone,
            'scheduled_at'     => $scheduledAt,
            'delivery_channel' => $channel,
            'language'         => $language,
        ];
        if ($referenceId !== null) { $body['reference_id'] = $referenceId; }

        return $this->request('POST', '/api/v1/otp/schedule', $body);
    }

    public function cancelScheduled(int $entryId): array
    {
        return $this->request('DELETE', '/api/v1/otp/schedule/' . $entryId);
    }

    public function listScheduled(?string $status = null, int $page = 1, int $pageSize = 25): array
    {
        $query = ['page' => $page, 'page_size' => $pageSize];
        if ($status !== null) { $query['status'] = $status; }

        return $this->request('GET', '/api/v1/otp/schedule', query: $query);
    }

    // ====================================================================== //
    //  TOTP
    // ====================================================================== //

    public function enrollTotp(string $phone): array
    {
        return $this->request('POST', '/api/v1/totp/enroll', ['phone_number' => $phone]);
    }

    public function verifyTotp(string $phone, string $code): array
    {
        return $this->request('POST', '/api/v1/totp/verify', ['phone_number' => $phone, 'code' => $code]);
    }

    public function totpStatus(string $phone): array
    {
        return $this->request('GET', '/api/v1/totp/status/' . rawurlencode($phone));
    }

    public function unenrollTotp(string $phone): array
    {
        return $this->request('DELETE', '/api/v1/totp/enrollment/' . rawurlencode($phone));
    }

    public function generateBackupCodes(string $phone): array
    {
        return $this->request('POST', '/api/v1/totp/backup-codes', ['phone_number' => $phone]);
    }

    // ====================================================================== //
    //  Magic links
    // ====================================================================== //

    public function sendMagicLink(
        string $email,
        ?string $redirectUrl = null,
        ?array $context = null,
        ?int $ttlSeconds = null,
    ): array {
        $body = ['email' => $email];
        if ($redirectUrl !== null) { $body['redirect_url'] = $redirectUrl; }
        if ($context !== null)     { $body['context']      = $context; }
        if ($ttlSeconds !== null)  { $body['ttl_seconds']  = $ttlSeconds; }

        return $this->request('POST', '/api/v1/magic-link/send', $body);
    }

    public function getMagicLink(string $requestId): array
    {
        return $this->request('GET', '/api/v1/magic-link/' . rawurlencode($requestId));
    }

    public function cancelMagicLink(string $requestId): array
    {
        return $this->request('DELETE', '/api/v1/magic-link/' . rawurlencode($requestId));
    }

    public function waitForMagicLink(string $requestId, int $timeoutSeconds = 900, float $pollIntervalSeconds = 3.0): array
    {
        return $this->pollUntilTerminal(
            fn () => $this->getMagicLink($requestId),
            self::TERMINAL_MAGIC_LINK,
            $timeoutSeconds,
            $pollIntervalSeconds,
        );
    }

    // ====================================================================== //
    //  Silent / push-approval auth
    // ====================================================================== //

    public function requestAuth(string $phone, ?array $context = null, bool $allowSilent = false): array
    {
        $body = ['phone_number' => $phone, 'allow_silent' => $allowSilent];
        if ($context !== null) { $body['context'] = $context; }

        return $this->request('POST', '/api/v1/auth/request', $body);
    }

    public function getAuthRequest(string $requestId): array
    {
        return $this->request('GET', '/api/v1/auth/request/' . rawurlencode($requestId));
    }

    public function cancelAuthRequest(string $requestId): array
    {
        return $this->request('DELETE', '/api/v1/auth/request/' . rawurlencode($requestId));
    }

    public function waitForAuth(string $requestId, int $timeoutSeconds = 120, float $pollIntervalSeconds = 2.0): array
    {
        return $this->pollUntilTerminal(
            fn () => $this->getAuthRequest($requestId),
            self::TERMINAL_AUTH,
            $timeoutSeconds,
            $pollIntervalSeconds,
        );
    }

    // ====================================================================== //
    //  WebAuthn / passkeys
    // ====================================================================== //

    public function webauthnRegister(string $subjectValue, string $subjectType = 'email', ?string $redirectUrl = null): array
    {
        return $this->request('POST', '/api/v1/webauthn/register', [
            'subject_type'  => $subjectType,
            'subject_value' => $subjectValue,
            'redirect_url'  => $redirectUrl,
        ]);
    }

    public function webauthnAuthenticate(string $subjectValue, string $subjectType = 'email', ?string $redirectUrl = null): array
    {
        return $this->request('POST', '/api/v1/webauthn/authenticate', [
            'subject_type'  => $subjectType,
            'subject_value' => $subjectValue,
            'redirect_url'  => $redirectUrl,
        ]);
    }

    public function getWebauthn(string $requestId): array
    {
        return $this->request('GET', '/api/v1/webauthn/' . rawurlencode($requestId));
    }

    public function cancelWebauthn(string $requestId): array
    {
        return $this->request('DELETE', '/api/v1/webauthn/' . rawurlencode($requestId));
    }

    public function waitForWebauthn(string $requestId, int $timeoutSeconds = 300, float $pollIntervalSeconds = 2.0): array
    {
        return $this->pollUntilTerminal(
            fn () => $this->getWebauthn($requestId),
            self::TERMINAL_WEBAUTHN,
            $timeoutSeconds,
            $pollIntervalSeconds,
        );
    }

    // ====================================================================== //
    //  Internals
    // ====================================================================== //

    /**
     * @param array<string, mixed>|null $body
     * @param array<string, scalar|null>|null $query
     * @return array<string, mixed>
     */
    private function request(string $method, string $path, ?array $body = null, ?array $query = null): array
    {
        $options = [
            'headers' => [
                'Authorization' => 'Bearer ' . $this->apiKey,
                'Accept'        => 'application/json',
                'User-Agent'    => 'safwatech-otp-php/' . self::VERSION,
            ],
        ];
        if ($body !== null) {
            $options['json'] = $body;
        }
        if ($query !== null && $query !== []) {
            $options['query'] = $query;
        }

        try {
            $response = $this->http->request($method, $this->baseUrl . $path, $options);
        } catch (BadResponseException $e) {
            // Only thrown when `http_errors` is true (default Guzzle config).
            // We disable it above; this branch is defensive.
            $this->throwFromResponse($e->getResponse(), $e);
        } catch (GuzzleException $e) {
            throw new OTPClientException(0, ['error' => $e->getMessage()], null, $e);
        }

        return $this->decode($response);
    }

    /**
     * @return array<string, mixed>
     */
    private function decode(ResponseInterface $response): array
    {
        $status = $response->getStatusCode();
        $raw    = (string) $response->getBody();
        try {
            $decoded = $raw === '' ? [] : json_decode($raw, true, flags: JSON_THROW_ON_ERROR);
            if (!is_array($decoded)) {
                $decoded = ['raw' => $raw];
            }
        } catch (JsonException) {
            $decoded = ['raw' => $raw];
        }

        if ($status >= 200 && $status < 300) {
            return $decoded;
        }

        $retryAfter = null;
        $ra = $response->getHeaderLine('Retry-After');
        if ($ra !== '' && ctype_digit($ra)) {
            $retryAfter = (int) $ra;
        }

        throw new OTPClientException($status, $decoded, $retryAfter);
    }

    private function throwFromResponse(?ResponseInterface $response, \Throwable $previous): never
    {
        if ($response === null) {
            throw new OTPClientException(0, ['error' => $previous->getMessage()], null, $previous);
        }
        // decode() throws; convince static analysers.
        $this->decode($response);
        throw new OTPClientException($response->getStatusCode(), [], null, $previous);
    }

    /**
     * @param callable():array<string, mixed> $fetch
     * @param list<string> $terminal
     * @return array<string, mixed>
     */
    private function pollUntilTerminal(callable $fetch, array $terminal, int $timeoutSeconds, float $pollIntervalSeconds): array
    {
        $deadline = microtime(true) + $timeoutSeconds;
        $last     = $fetch();
        while (!in_array($last['result']['status'] ?? null, $terminal, true)) {
            if (microtime(true) >= $deadline) {
                return $last;
            }
            usleep((int) ($pollIntervalSeconds * 1_000_000));
            $last = $fetch();
        }

        return $last;
    }
}
