<?php

namespace App;

class Legacy
{
    public function cacheKey(string $value): string
    {
        return md5($value);
    }

    public function encrypt(string $data, string $key): string
    {
        return openssl_encrypt($data, 'des-ede3-cbc', $key, 0, substr($key, 0, 8));
    }

    public function sign(string $data, $privateKey): string
    {
        openssl_sign($data, $signature, $privateKey, OPENSSL_ALGO_SHA256);
        return $signature;
    }

    public function webhook(string $body, string $secret): string
    {
        return hash_hmac('sha1', $body, $secret);
    }

    public function newKey()
    {
        return openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
    }
}
