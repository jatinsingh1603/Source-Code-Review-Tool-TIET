<?php

use App\Http\Controllers\OrderController;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;

Route::get('/orders/{number}', [OrderController::class, 'show']);
Route::post('/orders', 'OrderController@store');
Route::get('/orders/{number}/edit', [OrderController::class, 'edit']);
Route::get('/find', function (Request $request) {
    return DB::select("SELECT * FROM orders WHERE name = '" . $request->query('name') . "'"); // taint: http_param.sql
});
