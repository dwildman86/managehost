<?php
declare(strict_types=1);

namespace ManageHost\Data;

/** A request the Data tab can't carry out; the message is shown to the person as is. */
final class BrowserException extends \RuntimeException
{
}
