<?php

namespace App\Http\Controllers\Api;

use App\Http\Controllers\Controller;
use Illuminate\Http\Request;
use App\Models\User;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Hash;
use Tymon\JWTAuth\Facades\JWTAuth;
use Tymon\JWTAuth\Exceptions\JWTException;

class UserController extends Controller
{

    public function login(Request $request)
    {
        $credentials = $request->validate([
            'email' => 'required|email',
            'password' => 'required',
        ]);
        
        try {
            if (!$token = JWTAuth::attempt($credentials)) {
                return response()->json([
                    'success' => false,
                    'message' => 'بيانات الدخول غير صحيحة'
                ], 401);
            }
            
            $user = Auth::user();
            
            return response()->json([
                'success' => true,
                'user' => [
                    'id' => $user->id,
                    'name' => $user->name,
                    'email' => $user->email,
                    'role' => $user->role
                ],
                'token' => $token,
                'token_type' => 'bearer',
                'message' => 'تم تسجيل الدخول بنجاح'
            ]);
            
        } catch (JWTException $e) {
            return response()->json([
                'success' => false,
                'message' => 'حدث خطأ في إنشاء التوكن'
            ], 500);
        }
    }
    
  
    public function register(Request $request)
    {
        $validated = $request->validate([
            'name' => 'required',
            'email' => 'required|email|unique:users',
            'password' => 'required|min:8',
            'role' => 'required|in:admin,user'
        ]);
        
        $validated['password'] = Hash::make($validated['password']);
        
        $user = User::create($validated);
        
        $token = JWTAuth::fromUser($user);
        
        return response()->json([
            'success' => true,
            'user' => [
                'id' => $user->id,
                'name' => $user->name,
                'email' => $user->email,
                'role' => $user->role
            ],
            'token' => $token,
            'token_type' => 'bearer',
            'message' => 'تم إنشاء الحساب بنجاح'
        ], 201);
    }
    
 
    public function logout(Request $request)
    {
        try {
            JWTAuth::invalidate(JWTAuth::getToken());
            
            return response()->json([
                'success' => true,
                'message' => 'تم تسجيل الخروج بنجاح'
            ]);
            
        } catch (JWTException $e) {
            return response()->json([
                'success' => false,
                'message' => 'حدث خطأ أثناء تسجيل الخروج'
            ], 500);
        }
    }
    

    public function me(Request $request)
    {
        try {
            $user = JWTAuth::parseToken()->authenticate();
            
            if (!$user) {
                return response()->json([
                    'success' => false,
                    'message' => 'المستخدم غير موجود'
                ], 404);
            }
            
            return response()->json([
                'success' => true,
                'user' => [
                    'id' => $user->id,
                    'name' => $user->name,
                    'email' => $user->email,
                    'role' => $user->role
                ]
            ]);
            
        } catch (JWTException $e) {
            return response()->json([
                'success' => false,
'message' => 'توكن غير صالح'
            ], 401);
        }
    }
    

    public function index(Request $request)
    {
        try {
            $user = JWTAuth::parseToken()->authenticate();
            
            if ($user->role !== 'admin') {
                return response()->json([
                    'success' => false,
                    'message' => 'ليس لديك صلاحية للوصول لهذه البيانات'
                ], 403);
            }
            
            $users = User::select('id', 'name', 'email', 'role', 'created_at')->get();
            
            return response()->json([
                'success' => true,
                'users' => $users
            ]);
            
        } catch (JWTException $e) {
            return response()->json([
                'success' => false,
                'message' => 'توكن غير صالح'
            ], 401);
        }
    }

    public function update($id, Request $request)
    {
        try {
            $currentUser = JWTAuth::parseToken()->authenticate();
            $user = User::find($id);
            
            if (!$user) {
                return response()->json([
                    'success' => false,
                    'message' => 'المستخدم غير موجود'
                ], 404);
            }
            
            if ($currentUser->role !== 'admin' && $currentUser->id != $id) {
                return response()->json([
                    'success' => false,
                    'message' => 'ليس لديك صلاحية لتعديل هذه البيانات'
                ], 403);
            }
            
            $validated = $request->validate([
                'name' => 'sometimes|required',
                'email' => 'sometimes|required|email|unique:users,email,' . $id,
                'password' => 'sometimes|min:8',
                'role' => 'sometimes|in:admin,user'
            ]);
            
            if (isset($validated['role']) && $currentUser->role !== 'admin') {
                unset($validated['role']);
            }
            
            if (isset($validated['password'])) {
                $validated['password'] = Hash::make($validated['password']);
            }
            
            $user->update($validated);
            
            return response()->json([
                'success' => true,
                'user' => [
                    'id' => $user->id,
                    'name' => $user->name,
                    'email' => $user->email,
                    'role' => $user->role
                ],
                'message' => 'تم تحديث البيانات بنجاح'
            ]);
            
        } catch (JWTException $e) {
            return response()->json([
                'success' => false,
                'message' => 'توكن غير صالح'
            ], 401);
        }
    }
    

   public function destroy($id, Request $request)
{     
    try {
        $currentUser = JWTAuth::parseToken()->authenticate();
        

        if ($currentUser->id == $id) {
        
            if ($currentUser->role !== 'admin') 
                {
                return response()->json([
                    'success' => false,
                    'message' => 'لا يمكن للمستخدم العادي حذف حسابه'
                ], 403);
            }
            
      
            $adminCount = User::where('role', 'admin')->count();
            if ($adminCount <= 1)
                 {
                return response()->json([
                    'success' => false,
                    'message' => 'لا يمكن حذف آخر مسؤول في النظام'
                ], 403);
            }
            
            $currentUser->delete();
            
            return response()->json([
                'success' => true,
                'message' => 'تم حذف حسابك بنجاح. سيتم تسجيل خروجك.',
                'self_delete' => true
            ]);
        }
        
    
        if ($currentUser->role !== 'admin') {
            return response()->json([
                'success' => false,
                'message' => 'ليس لديك صلاحية لحذف المستخدمين'
            ], 403);
        }
        
        $user = User::find($id);
        
        if (!$user) {
            return response()->json([
                'success' => false,
                'message' => 'المستخدم غير موجود'
            ], 404);
        }
        
   
        if ($user->role === 'admin') {
            $adminCount = User::where('role', 'admin')->count();
            if ($adminCount <= 1) {
                return response()->json([
                    'success' => false,
                    'message' => 'لا يمكن حذف آخر مسؤول في النظام'
                ], 403);
            }
        }
        
        $user->delete();
        
        return response()->json([
            'success' => true,
            'message' => 'تم حذف المستخدم بنجاح',
            'deleted_user' => [
                'id' => $user->id,
                'name' => $user->name,
                'role' => $user->role
            ]
        ]);
        
    } catch (JWTException $e) {
        return response()->json([
            'success' => false,
            'message' => 'توكن غير صالح'
        ], 401);
    }
}

    

    public function refreshToken(Request $request)
    {
        try {
            $newToken = JWTAuth::refresh(JWTAuth::getToken());
            
            return response()->json([
                'success' => true,
                'token' => $newToken,
                'token_type' => 'bearer'
            ]);
            
        } catch (JWTException $e) {
            return response()->json([
                'success' => false,
                'message' => 'لا يمكن تجديد التوكن'
            ], 401);
        }
    }
    

    public function checkToken(Request $request)
    {
        try {
            $user = JWTAuth::parseToken()->authenticate();
            
            return response()->json([
                'success' => true,
                'message' => 'التوكن صالح',
                'user' => [
                    'id' => $user->id,
                    'name' => $user->name,
                    'email' => $user->email
                ]
            ]);
            
        } catch (JWTException $e) {
            return response()->json([
                'success' => false,
                'message' => 'التوكن غير صالح'
            ], 401);
        }
    }
}
