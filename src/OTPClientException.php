<?php

declare(strict_types=1);

namespace Safwatech\Otp;

use RuntimeException;
use Throwable;

/**
 * Thrown for any non-2xx response from the platform, or for transport errors.
 *
 * Carries the HTTP status code, the decoded JSON payload (or `['raw' => '...']`
 * if the body wasn't JSON), and the `Retry-After` value for 429s when present.
 */
final class OTPClientException extends RuntimeException
{
    /**
     * @param array<string, mixed>|array{raw: string} $payload
     */
    public function __construct(
        public readonly int $status,
        public readonly array $payload,
        public readonly ?int $retryAfter = null,
        ?Throwable $previous = null,
    ) {
        parent::__construct(
            sprintf('OTP API error %d: %s', $status, json_encode($payload, JSON_UNESCAPED_SLASHES)),
            $status,
            $previous,
        );
    }
}
