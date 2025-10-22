#pragma once
#ifndef INTERFACE_MAIN_H
#define INTERFACE_MAIN_H



void printf_log();
//外部函数 .dll文件总入口
_declspec(dllexport) int interface_main(const char* path);

//外部函数 用于测试是否成功调用 .dll
_declspec(dllexport) int dll_test();

_declspec(dllexport) void teststring(const char* str, int size);


#endif



