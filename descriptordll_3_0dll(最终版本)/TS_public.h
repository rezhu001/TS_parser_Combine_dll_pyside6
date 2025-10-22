#ifndef TS_PUBLIC_H
#define TS_PUBLIC_H


//引用 H 文件

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cJSON.h"


//宏定义
//#define TS_path "C:\\Users\\m4a11\\Desktop\\_0831_143004.ts"

#define TS_path "C:\\Users\\m4a11\\Desktop\\001.ts"
#define file_end 11111  //文件结束标志，详细参考函数  abstract_PID（）


//定义指针
FILE * file_handle;     //指向TS流的指针

extern cJSON* ts_json;
extern FILE* ts_json_fp;
extern char* ts_json_str;


//定义变量
int i, j; 
unsigned int k;    //循环变量，该变量用于for循环

//定义TS包头结构体
typedef struct TS_packet_header
{
    unsigned int sync_byte                          : 8;    // 固定为0X47
    unsigned int transport_error_indicator          : 1;    //若值为‘0’ 表示当前包没有发生传输错误，‘1’表示该包至少有1bits传输错误
    unsigned int payload_unit_start_indicator       : 1;    //若值为‘0’ 负载单元开始标志
    unsigned int transport_priority                 : 1;    //若值为‘0’ 表示当钱包是低优先级，‘1’表示是高优先级
    unsigned int PID                                : 13;   // PID包的唯一表示号码
    unsigned int transport_scrambling_control       : 2;    //若值为‘0x00’ 表示节目没有加密，其他则表示已经加密
    unsigned int adaption_field_control             : 2;    //若值为‘0x01’ 附加区域控制
    unsigned int continuity_counter                 : 4;    //若值为‘0x02’ 表示当前传送的相同类型的包是第 3 个

    unsigned int pointer_field                      : 1;
} TS_packet_header;


//定义PMT的PID

typedef struct PMT_PID
{
    unsigned int Program_number[50];
    unsigned int PMT_PID[50];
    unsigned int collected_PMT_ok_sign[50];
    int program_all_number;
    int collected_PMT_number;
}PMT_PID;
PMT_PID PMT_PID_Data;


//函数
FILE* open_TS(const char *file_path);
int judged_ts_188_or_204(FILE * file_handle);
int close_TS(FILE * file_handle);
int File_size(FILE *file_handle);
void Read_TS_packet(FILE *file_handle, unsigned char *packet_buf, int len);
short abstract_PID(FILE *file_handle, int package_length);
TS_packet_header Import_package_head(TS_packet_header *TSpackethead, unsigned char *packetbuffer, int i);
void printf_PMT_PID(int output);


//读取一个TS包头文件到包头结构体中,输出PID
int read_packagehead_and_write_structure(FILE *file_handle, int package_length);
//删除所有生成文件
void remove_all_file();

#endif // TS_PUBLIC_H
