<?php
// return md5($value);  -- old code, removed
# sha1($x) was here too
$md5 = 'column';
$sha1 = $md5;

class Notes
{
    public function md5(string $v): string
    {
        return strtoupper($v);
    }

    public function use(): string
    {
        return $this->md5('x') . self::class;
    }
}
