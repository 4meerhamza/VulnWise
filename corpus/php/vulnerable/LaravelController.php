<?php
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class ItemController
{
    public function search(Request $request)
    {
        $term = $request->input('q');
        return DB::select("SELECT * FROM items WHERE name LIKE '%" . $term . "%'"); // EXPECT: sqli
    }
}
