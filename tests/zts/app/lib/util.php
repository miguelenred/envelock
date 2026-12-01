<?php
declare(strict_types=1);
namespace Stress\Util;

function fib(int $n): int { static $memo = []; if ($n < 2) { return $n; } return $memo[$n] ??= fib($n - 1) + fib($n - 2); }

/** @return list<int> */
function collect(callable $f, int $n): array { $out = []; for ($i = 0; $i < $n; $i++) { $out[] = $f($i); } return $out; }

function boom(): never { throw new \DomainException('boom'); }
