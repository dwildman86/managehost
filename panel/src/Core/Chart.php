<?php
declare(strict_types=1);

namespace ManageHost\Core;

/**
 * Server-rendered SVG time-series charts.
 *
 * Follows one set of rules everywhere: 2px lines, a 10% area wash for single
 * series, hairline solid gridlines, one y-axis, clean tick values, a direct
 * label at the end of each line plus a legend for two or more series, a
 * crosshair tooltip listing every series (app.js), and a data table so no value
 * depends on hover or colour. Colours come from CSS custom properties
 * (--series-1, --series-2), stepped separately for light and dark.
 */
final class Chart
{
    private const W = 640;
    private const H = 200;
    private const PAD = ['t' => 14, 'r' => 64, 'b' => 26, 'l' => 48];

    /**
     * @param list<int> $times unix timestamps (x)
     * @param list<array{name: string, values: list<int|float|null>}> $series at most 2
     * @param array{unit?: string, title: string, decimals?: int, step?: int} $opt
     */
    public static function line(array $times, array $series, array $opt): string
    {
        $unit = $opt['unit'] ?? '';
        $dec = $opt['decimals'] ?? 0;
        $id = 'c' . substr(md5($opt['title'] . count($times)), 0, 8);
        $all = [];
        foreach ($series as $s) {
            foreach ($s['values'] as $v) {
                if ($v !== null) {
                    $all[] = (float) $v;
                }
            }
        }
        $hasData = $all !== [] && max($all) > 0;
        [$max, $ticks] = self::niceScale($hasData ? max($all) : 1.0);
        $x0 = self::PAD['l'];
        $x1 = self::W - self::PAD['r'];
        $y0 = self::H - self::PAD['b'];
        $y1 = self::PAD['t'];
        $n = max(1, count($times) - 1);
        $px = static fn (int $i): float => round($x0 + ($x1 - $x0) * $i / $n, 1);
        $py = static fn (float $v): float => round($y0 - ($y0 - $y1) * ($v / $max), 1);
        $fmt = static fn (float $v): string => number_format($v, $v < 10 && $dec > 0 ? $dec : ($v < 10 && $dec === 0 && floor($v) !== $v ? 1 : 0));

        $svg = '<svg viewBox="0 0 ' . self::W . ' ' . self::H . '" role="img" aria-label="' . e($opt['title']) . '" class="chart-svg">';
        foreach ($ticks as $t) {
            $y = $py($t);
            $svg .= '<line class="chart-grid" x1="' . $x0 . '" x2="' . $x1 . '" y1="' . $y . '" y2="' . $y . '"/>';
            $svg .= '<text class="chart-tick" x="' . ($x0 - 8) . '" y="' . ($y + 4) . '" text-anchor="end">' . e(self::compact($t)) . '</text>';
        }
        // A handful of x labels, evenly spaced.
        $span = count($times) > 1 ? end($times) - $times[0] : 0;
        $xfmt = $span > 2 * 86400 ? 'j M' : 'H:i';
        $labels = min(6, count($times));
        for ($k = 0; $k < $labels; $k++) {
            $i = (int) round($k * (count($times) - 1) / max(1, $labels - 1));
            $anchor = $k === 0 ? 'start' : ($k === $labels - 1 ? 'end' : 'middle');
            $svg .= '<text class="chart-tick" x="' . $px($i) . '" y="' . (self::H - 6) . '" text-anchor="' . $anchor . '">' . gmdate($xfmt, $times[$i]) . '</text>';
        }

        $endLabels = [];
        foreach ($series as $si => $s) {
            $cls = 'series-' . ($si + 1);
            $points = [];
            foreach ($s['values'] as $i => $v) {
                if ($v !== null) {
                    $points[] = [$px($i), $py((float) $v)];
                }
            }
            if ($points === []) {
                continue;
            }
            $path = 'M' . implode(' L', array_map(static fn ($p) => $p[0] . ',' . $p[1], $points));
            if (count($series) === 1 && count($points) > 1) {
                $svg .= '<path class="chart-area ' . $cls . '" d="' . $path . ' L' . end($points)[0] . ',' . $y0 . ' L' . $points[0][0] . ',' . $y0 . ' Z"/>';
            }
            $svg .= '<path class="chart-line ' . $cls . '" d="' . $path . '"/>';
            $last = end($points);
            $svg .= '<circle class="chart-dot ' . $cls . '" cx="' . $last[0] . '" cy="' . $last[1] . '" r="4"/>';
            $lastVal = null;
            foreach (array_reverse($s['values']) as $v) {
                if ($v !== null) {
                    $lastVal = (float) $v;
                    break;
                }
            }
            $endLabels[] = ['y' => $last[1], 'x' => $last[0], 'text' => (count($series) > 1 ? $s['name'] . ' ' : '') . ($lastVal !== null ? $fmt($lastVal) . $unit : '')];
        }
        // Direct end labels; nudge apart when they would collide.
        usort($endLabels, static fn ($a, $b) => $a['y'] <=> $b['y']);
        for ($i = 1; $i < count($endLabels); $i++) {
            if ($endLabels[$i]['y'] - $endLabels[$i - 1]['y'] < 14) {
                $endLabels[$i]['y'] = $endLabels[$i - 1]['y'] + 14;
            }
        }
        foreach ($endLabels as $l) {
            $svg .= '<text class="chart-end" x="' . ($l['x'] + 8) . '" y="' . (min($y0, max($y1 + 8, $l['y'])) + 4) . '">' . e($l['text']) . '</text>';
        }
        $svg .= '<line class="chart-cross" x1="0" x2="0" y1="' . $y1 . '" y2="' . $y0 . '" hidden/>';
        $svg .= '<rect class="chart-hit" x="' . $x0 . '" y="' . $y1 . '" width="' . ($x1 - $x0) . '" height="' . ($y0 - $y1) . '"/>';
        $svg .= '</svg>';

        $data = [
            'x0' => $x0, 'x1' => $x1, 'w' => self::W, 'unit' => $unit, 'dec' => $dec, 'fmt' => $xfmt === 'j M' ? 'day' : 'time',
            't' => $times,
            's' => array_map(static fn ($s) => ['n' => $s['name'], 'v' => $s['values']], $series),
        ];

        $legend = '';
        if (count($series) > 1) {
            $legend = '<ul class="chart-legend">';
            foreach ($series as $si => $s) {
                $legend .= '<li><span class="chart-key series-' . ($si + 1) . '"></span>' . e($s['name']) . '</li>';
            }
            $legend .= '</ul>';
        }

        $table = '<details class="chart-table"><summary>Data table</summary><div class="table-wrap"><table class="table"><thead><tr><th>Time (UTC)</th>';
        foreach ($series as $s) {
            $table .= '<th class="right">' . e($s['name']) . '</th>';
        }
        $table .= '</tr></thead><tbody>';
        foreach (array_reverse(array_keys($times)) as $i) {
            $row = '';
            $any = false;
            foreach ($series as $s) {
                $v = $s['values'][$i] ?? null;
                $any = $any || $v !== null;
                $row .= '<td class="right">' . ($v === null ? '—' : e($fmt((float) $v) . $unit)) . '</td>';
            }
            if ($any) {
                $table .= '<tr><td>' . gmdate('j M H:i', $times[$i]) . '</td>' . $row . '</tr>';
            }
        }
        $table .= '</tbody></table></div></details>';

        return '<figure class="chart" id="' . $id . '" data-chart="' . e(json_encode($data, JSON_THROW_ON_ERROR)) . '">'
            . '<figcaption><strong>' . e($opt['title']) . '</strong>' . $legend . '</figcaption>'
            . ($hasData ? '' : '<p class="chart-empty muted">No data in this period yet.</p>')
            . '<div class="chart-plot">' . $svg . '<div class="chart-tip" role="status" hidden></div></div>'
            . $table . '</figure>';
    }

    /** @return array{0: float, 1: list<float>} axis max and tick values (clean numbers, 4–5 ticks) */
    public static function niceScale(float $max): array
    {
        $max = max($max, 1e-9);
        $rough = $max / 4;
        $mag = 10 ** floor(log10($rough));
        $step = $mag;
        foreach ([1, 2, 2.5, 5, 10] as $m) {
            if ($m * $mag >= $rough) {
                $step = $m * $mag;
                break;
            }
        }
        $top = ceil($max / $step) * $step;
        $ticks = [];
        for ($v = 0.0; $v <= $top + $step / 2; $v += $step) {
            $ticks[] = round($v, 6);
        }
        return [$top, $ticks];
    }

    public static function compact(float $v): string
    {
        return match (true) {
            $v >= 1_000_000 => rtrim(rtrim(number_format($v / 1_000_000, 1), '0'), '.') . 'M',
            $v >= 10_000 => rtrim(rtrim(number_format($v / 1000, 1), '0'), '.') . 'K',
            $v < 10 && floor($v) !== $v => rtrim(rtrim(number_format($v, 2), '0'), '.'),
            default => number_format($v),
        };
    }
}
