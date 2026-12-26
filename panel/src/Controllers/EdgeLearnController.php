<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Auth;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Edge\EdgeLearn;

/** Edge rules learned from the logs (admins): what started by itself, and suggestions to apply or dismiss. */
final class EdgeLearnController extends Controller
{
    public function index(Request $request): Response
    {
        $db = $this->db();
        $rows = $db->all(
            "SELECT l.*, z.name AS zone FROM edge_learned l LEFT JOIN zones z ON z.id = l.zone_id
              ORDER BY FIELD(l.status, 'suggested', 'trial', 'active', 'expired', 'removed', 'dismissed'), l.id DESC LIMIT 500",
        );
        return $this->view('edge_learned', [
            'title' => 'Learned edge rules',
            'rows' => $rows,
            'settings' => EdgeLearn::settings(),
        ]);
    }

    public function decide(Request $request): Response
    {
        $decision = $request->string('decision');
        $user = Auth::user();
        try {
            $r = (new EdgeLearn($this->db()))->decide((int) $request->param('id'), $decision, (string) ($user['email'] ?? 'an administrator'));
        } catch (\RuntimeException | \InvalidArgumentException $e) {
            return $this->redirect('/edge/learned', $e->getMessage(), 'error');
        }
        Auth::audit('edge.learned_' . $decision, "#{$r['id']} {$r['kind']} {$r['value']}" . ($r['zone_id'] ? " zone #{$r['zone_id']}" : ''));
        return $this->redirect('/edge/learned', match ($decision) {
            'approve' => in_array($r['kind'], ['country', 'asn'], true) ? 'Added to the zone\'s security settings.' : 'The rule now blocks on every site behind the WILDYE firewall.',
            'remove' => 'Rule removed. The edges drop it within a minute.',
            default => 'Suggestion dismissed for 30 days.',
        });
    }
}
