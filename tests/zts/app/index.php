<?php
declare(strict_types=1);
require __DIR__ . '/lib/shapes.php';
require __DIR__ . '/lib/util.php';

use Stress\Shapes\{Circle, Square, Kind};
use function Stress\Util\{fib, collect};

$total = 0;
foreach ([new Circle(2), new Square(3), new Circle(1.5)] as $shape) {
    $total += (int) round($shape->area() * 100) + $shape->kind()->value;
}
$total += fib(20);
$total += array_sum(collect(static fn (int $i): int => $i * $i, 10));
try {
    \Stress\Util\boom();
} catch (\DomainException $e) {
    $total += strlen($e->getMessage());
}
$gen = (static function () { for ($i = 1; $i <= 5; $i++) { yield $i => $i * 3; } })();
foreach ($gen as $k => $v) { $total += $k * $v; }
$expected = 10087;   // shapes 2868 + fib(20) 6765 + squares 285 + strlen("boom") 4 + generator 165
echo $total === $expected ? "OK {$total}\n" : "BAD {$total} expected {$expected}\n";
