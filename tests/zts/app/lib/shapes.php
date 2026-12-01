<?php
declare(strict_types=1);
namespace Stress\Shapes;

enum Kind: int { case Round = 1; case Angular = 2; }

interface Shape { public function area(): float; public function kind(): Kind; }

trait Named { public function name(): string { return static::class; } }

abstract class Base implements Shape { use Named; protected static int $made = 0;
    public function __construct() { static::$made++; } }

final class Circle extends Base {
    public function __construct(private readonly float $r) { parent::__construct(); }
    public function area(): float { return M_PI * $this->r ** 2; }
    public function kind(): Kind { return Kind::Round; }
}

final class Square extends Base {
    public function __construct(private readonly float $s) { parent::__construct(); }
    public function area(): float { return $this->s * $this->s; }
    public function kind(): Kind { return Kind::Angular; }
}
