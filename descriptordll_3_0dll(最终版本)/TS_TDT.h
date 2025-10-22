#ifndef TS_TDT_H
#define TS_TDT_H

#include "TS_public.h"
#include "descriptor.h"

//保存TDT的数据柔性数组
typedef struct TDT_Data
{
    int section_all_length;
    unsigned char TDT_Data[];
}TDT_Data;


typedef struct TDT_packet_header
{
    unsigned int table_id                           : 8;
    unsigned int section_systax_indicator           : 1;
    unsigned int reserved_future_use                : 1;
    unsigned int reserved                           : 2;
    unsigned int secton_length                      :12;

    unsigned char MJD_Data[2];                      //MJD格式的日期
    unsigned char UTC_Time[3];                      //UTC格式的时间

}TDT_packet_header;

typedef struct TOT_packet_header
{
    unsigned int table_id                           : 8;
    unsigned int section_systax_indicator           : 1;
    unsigned int reserved_future_use                : 1;
    unsigned int reserved1                          : 2;
    unsigned int secton_length                      :12;

    unsigned char MJD_Data[2];                      //MJD格式的日期  :16
    unsigned char UTC_Time[3];                      //UTC格式的时间  :24

    unsigned int reserved2                          : 4;
    unsigned int descriptors_loop_length            :12;

    //描述子和CRC32

}TOT_packet_header;




int TS_TDT_Analyse(unsigned char *packetbuffer, int package_length);
void shift_TS_TDT_data(TDT_Data* (*TDT_Data_Path), unsigned int payload_unit_start_indicator);
void Import_TDT_head(unsigned char *TDT_Data, TDT_packet_header* TDTpacket_header, int i);
void printf_TDT_Data(TDT_packet_header TDTpacket_header);
void Import_TOT_head(unsigned char* TOT_Data, TOT_packet_header* TOTpacket_header, Local_time_offset_descriptor* Localtime_offset_descriptor, int j);
void printf_TOT_Data(TOT_packet_header TOTpacket_header, Local_time_offset_descriptor Localtime_offset_descriptor);
void fprintf_TDT_Data(TDT_packet_header TDTpacket_header, FILE *fp);
void fprintf_TOT_Data(TOT_packet_header TOTpacket_header, Local_time_offset_descriptor Localtime_offset_descriptor, FILE* fp);

#endif // TS_TDT_H
