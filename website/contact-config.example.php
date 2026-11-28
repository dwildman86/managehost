<?php
// Copy to contact-config.php (next to contact.php) and set your addresses.
// Requesting this file over the web outputs nothing.
return [
    // Where enquiries are delivered.
    'to' => 'hello@wildye.co.uk',
    // Sender address: must be one your mail setup is allowed to send from (SPF/DKIM).
    'from' => 'website@wildye.co.uk',
    // Messages per visitor (IP address) per hour before we ask them to wait.
    'per_hour' => 5,
];
