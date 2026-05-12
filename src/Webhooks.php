<?php

declare(strict_types=1);

namespace Safwatech\Otp;

/**
 * Webhook signature verification.
 *
 * The platform sends three headers per delivery:
 *
 *     X-Webhook-Timestamp: 1714573200            (Unix seconds, as text)
 *     X-Webhook-Signature: v1=<hex hmac_sha256>  (over "{ts}.{body}")
 *     X-Webhook-Id: 42                            (stable per delivery)
 *
 * `verify()` performs the recommended three-step check: timestamp freshness,
 * `v1=` segment extraction, recompute `HMAC-SHA256(secret, "{ts}.{body}")` and
 * `hash_equals` compare. The legacy `X-Signature` header (hex hmac over body
 * only, no timestamp) is still emitted for older receivers — prefer `v1`.
 */
final class Webhooks
{
    public static function verify(
        string $rawBody,
        string $secret,
        string $signatureHeader,
        string $timestampHeader,
        int $toleranceSeconds = 300,
    ): bool {
        if ($timestampHeader === '' || !ctype_digit(ltrim($timestampHeader, '-'))) {
            return false;
        }
        $ts = (int) $timestampHeader;
        if (abs(time() - $ts) > $toleranceSeconds) {
            return false;
        }

        $sig = null;
        foreach (explode(',', $signatureHeader) as $part) {
            $part = trim($part);
            if (str_starts_with($part, 'v1=')) {
                $sig = substr($part, 3);
                break;
            }
        }
        if ($sig === null || $sig === '') {
            return false;
        }

        $expected = hash_hmac('sha256', $ts . '.' . $rawBody, $secret);

        return hash_equals($expected, $sig);
    }
}
