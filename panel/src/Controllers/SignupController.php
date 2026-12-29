<?php
declare(strict_types=1);

namespace ManageHost\Controllers;

use ManageHost\Billing\Signup;
use ManageHost\Core\Auth;
use ManageHost\Core\HttpException;
use ManageHost\Core\Request;
use ManageHost\Core\Response;
use ManageHost\Core\Session;
use ManageHost\Core\ValidationException;
use ManageHost\Core\View;

/**
 * Self-service sign-up: the form, "check your email", then the link from the
 * email, which asks for one click (so a mail scanner opening the link
 * doesn't use it up) before the account is made and signed in.
 */
final class SignupController extends Controller
{
    private function guard(): Signup
    {
        if (!Signup::enabled()) {
            throw new HttpException(404);
        }
        return new Signup($this->db());
    }

    private function page(string $view, array $data): Response
    {
        return Response::html(View::render($view, $data, 'layouts/guest'));
    }

    public function show(Request $request): Response
    {
        $this->guard();
        if (Auth::check()) {
            return Response::redirect('/');
        }
        if (Session::get('_signup_sent')) {
            Session::forget('_signup_sent');
            return $this->page('auth/signup-sent', ['title' => 'Check your email']);
        }
        $plan = $request->string('plan');
        return $this->page('auth/signup', [
            'title' => 'Create your account',
            'plans' => Signup::plans(),
            'plan' => in_array($plan, Signup::plans(), true) ? $plan : (Signup::plans()[0] ?? ''),
            'terms' => (string) config('legal.terms_url', ''),
            'human' => \ManageHost\Security\HumanCheck::issue($this->db(), 'signup', $request->ip()),
        ]);
    }

    public function store(Request $request): Response
    {
        $signup = $this->guard();
        // A field people never see: bots fill it in. Answer as if it worked.
        if (!\ManageHost\Security\HumanCheck::verify($this->db(), 'signup', $request->string('hc_salt'), $request->string('hc_nonce'))) {
            throw new ValidationException(['human' => "The browser check didn't finish. Wait for it, then continue."]);
        }
        if ($request->string('website') !== '') {
            Session::put('_signup_sent', true);
            return Response::redirect('/signup');
        }
        $signup->start([
            'name' => $request->string('name'),
            'company' => $request->string('company'),
            'email' => $request->string('email'),
            'password' => (string) ($request->post['password'] ?? ''),
            'plan' => $request->string('plan'),
            'terms' => $request->bool('terms'),
            'country' => strtoupper((string) ($request->server['HTTP_CF_IPCOUNTRY'] ?? '')),
        ], $request->ip());
        Session::put('_signup_sent', true);
        return Response::redirect('/signup');
    }

    public function showVerify(Request $request): Response
    {
        $signup = $this->guard();
        $token = $request->string('t');
        $pending = $signup->pending($token);
        return $this->page('auth/signup-verify', [
            'title' => 'Confirm your email',
            'token' => $pending ? $token : '',
            'email' => $pending['email'] ?? '',
        ]);
    }

    public function verify(Request $request): Response
    {
        $signup = $this->guard();
        try {
            $user = $signup->confirm($request->string('t'));
        } catch (ValidationException $e) {
            Session::flash('error', implode(' ', $e->errors));
            return Response::redirect('/login');
        }
        if ($user === null) {
            // Waiting for an admin to look at it.
            return $this->page('auth/signup-review', ['title' => 'Thank you']);
        }
        Auth::login($user, false);
        Auth::audit('customer.signup', (string) $user['billing_plan'], $request->ip());
        \ManageHost\Security\SignIns::signedIn($user, 'new account', $request->ip());
        Session::flash('success', 'Welcome. Your email is confirmed. Set up payment to open your account.');
        return Response::redirect('/billing');
    }

    // ------------------------------------------------------------ admins: review

    public function review(Request $request): Response
    {
        return $this->view('customers/signups', [
            'title' => 'Sign-ups to review',
            'waiting' => (new Signup($this->db()))->waiting(),
            'reviewOn' => Signup::reviewed(),
        ]);
    }

    public function approve(Request $request): Response
    {
        $admin = Auth::user();
        try {
            $user = (new Signup($this->db()))->approve((int) $request->param('id'), $admin);
        } catch (ValidationException $e) {
            Session::flash('error', implode(' ', $e->errors));
            return Response::redirect('/customers/signups');
        }
        Auth::audit('customer.signup.approve', (string) $user['email'], $request->ip());
        Session::flash('success', 'Account made for ' . ($user['company'] ?: $user['name']) . '. They\'ve been emailed to sign in and set up payment.');
        return Response::redirect('/customers/' . (int) $user['id']);
    }

    public function decline(Request $request): Response
    {
        $id = (int) $request->param('id');
        try {
            (new Signup($this->db()))->decline($id, Auth::user());
        } catch (ValidationException $e) {
            Session::flash('error', implode(' ', $e->errors));
            return Response::redirect('/customers/signups');
        }
        Auth::audit('customer.signup.decline', "signup #{$id}", $request->ip());
        Session::flash('success', 'Sign-up declined. They\'ve been told by email.');
        return Response::redirect('/customers/signups');
    }
}
