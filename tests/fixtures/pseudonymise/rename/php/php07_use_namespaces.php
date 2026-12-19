<?php
namespace Thapar\Hostel;

use Thapar\Hostel\Allotment\RoomRegister;
use Thapar\Hostel\Allotment\{WardenDesk, MessCounter as Mess};

function allot(RoomRegister $roomRegister, WardenDesk $wardenDesk): Mess
{
    return new Mess($roomRegister, $wardenDesk);
}
