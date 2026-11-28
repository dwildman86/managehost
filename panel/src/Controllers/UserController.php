<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Core\Auth;
use ManageHost\Core\HttpException;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Core\ValidationException;
use ManageHost\Core\Validator;

final class UserController extends Controller
{
    public function index(Request $request): Response
    {
        return $this->view('users/index', [
            'title' => 'Users',
            'users' => $this->db()->all(
                'SELECT u.*, (SELECT COUNT(*) FROM sites s WHERE s.user_id = u.id) AS site_count,
                        (SELECT COUNT(*) FROM `databases` d WHERE d.user_id = u.id) AS db_count
                   FROM users u ORDER BY u.role, u.name',
            ),
        ]);
    }

    public function store(Request $request): Response
    {
        $data = $this->validated($request, true);
        $this->db()->insert('users', [...$data, 'created_at' => gmdate('Y-m-d H:i:s')]);
        Auth::audit('user.create', $data['email']);
        return $this->redirect('/users', "Account created for {$data['email']}.");
    }

    public function edit(Request $request): Response
    {
        $account = $this->db()->first('SELECT * FROM users WHERE id = ?', [(int) $request->param('id')]) ?? throw new HttpException(404);
        return $this->view('users/edit', ['title' => "Edit {$account['name']}", 'account' => $account]);
    }

    public function update(Request $request): Response
    {
        $id = (int) $request->param('id');
        $this->db()->first('SELECT id FROM users WHERE id = ?', [$id]) ?? throw new HttpException(404);
        $data = $this->validated($request, false, $id);
        if ($id === Auth::id() && (($data['role'] ?? 'admin') !== 'admin' || ($data['is_active'] ?? 1) === 0)) {
            throw new ValidationException(['role' => 'You cannot demote or deactivate your own account.']);
        }
        if ($request->bool('reset_2fa')) {
            $data['totp_secret'] = null;
        }
        $this->db()->update('users', $data, 'id = ?', [$id]);
        Auth::audit('user.update', "#{$id}");
        return $this->redirect('/users', 'Account updated.');
    }

    /** @return array<string, mixed> */
    private function validated(Request $request, bool $creating, ?int $id = null): array
    {
        $errors = [];
        $email = Validator::email($request->string('email'));
        if ($email === null) {
            $errors['email'] = 'Enter a valid email address.';
        } elseif ($this->db()->scalar('SELECT 1 FROM users WHERE email = ? AND id <> ?', [$email, $id ?? 0])) {
            $errors['email'] = 'Another account already uses this email.';
        }
        $name = $request->string('name');
        if ($name === '' || mb_strlen($name) > 120) {
            $errors['name'] = 'Enter a name.';
        }
        $role = $request->string('role', 'customer');
        if (!in_array($role, ['admin', 'customer'], true)) {
            $errors['role'] = 'Choose a role.';
        }
        $password = (string) ($request->post['password'] ?? '');
        if (($creating || $password !== '') && strlen($password) < 12) {
            $errors['password'] = 'Use at least 12 characters.';
        }
        if ($errors) {
            throw new ValidationException($errors);
        }
        $data = [
            'name' => $name,
            'email' => $email,
            'role' => $role,
            'max_sites' => max(0, min(1000, $request->int('max_sites', 5))),
            'max_databases' => max(0, min(1000, $request->int('max_databases', 10))),
            'is_active' => $creating ? 1 : ($request->bool('is_active') ? 1 : 0),
        ];
        if ($password !== '') {
            $data['password_hash'] = Auth::hash($password);
        }
        return $data;
    }
}
