<?php

namespace App\Http\Controllers;

use App\Http\Requests\StoreOrder;
use App\Models\Order;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;

class OrderController
{
    public function show(string $number, Order $order)
    {
        DB::select('SELECT * FROM orders WHERE number = ?', [$number]);
        DB::table('orders')->where('number', $number)->get();
        DB::table('orders')->whereRaw("number = '$number'")->get(); // taint: http_param.sql
        return DB::select("SELECT * FROM orders WHERE id = {$order->id}");
    }

    public function store(StoreOrder $request)
    {
        Order::whereRaw('name = ' . $request->input('name'))->first(); // taint: http_param.sql
        Order::query()->orderBy($request->input('column'))->get();
        Order::orderByRaw($request->sort)->get(); // taint: http_param.sql
        Http::get($request->validated()['callback']); // taint: http_param.http
        DB::statement('DELETE FROM orders WHERE owner = ' . $request->user()->id);
        return redirect($request->input('next')); // taint: http_param.redirect
    }

    public function edit(Request $request, string $number)
    {
        $order = Order::query()->where('number', $number)->first();
        DB::statement("UPDATE orders SET seen = 1 WHERE owner = '{$order->owner}'");
        file_put_contents($request->file('sheet')->getRealPath(), '');
        if ($request->input('back')) {
            return redirect('/orders/' . $number);
        }
        return redirect('https://' . $request->input('host')); // taint: http_param.redirect
    }

    public function each(callable $apply, Request $request)
    {
        $apply($request->input('name'));
        $function = $request->input('function');
        $function(); // taint: http_param.code
    }

    public function export(Request $request)
    {
        $name = $request->file('sheet')->getClientOriginalName();
        file_put_contents(storage_path($name), ''); // taint: http_upload.path
        abort_unless($request->user(), 403);
        return response()->download('/srv/' . request('file')); // taint: http_param.path
    }
}
