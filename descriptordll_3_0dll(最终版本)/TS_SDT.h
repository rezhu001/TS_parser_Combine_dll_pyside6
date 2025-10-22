#ifndef TS_SDT_H
#define TS_SDT_H

#include "TS_public.h"

typedef struct untreated_data       //存储一个TS包的数据
{
    unsigned int package_data_length;
    unsigned char untreated_data[];
}untreated_data;

typedef struct SDT_Section_Data     //存储一个 section 包的数据
{
    int section_number;
    int section_length;
    unsigned char SDT_Data[];
}SDT_Section_Data;

typedef struct SDT_all_Data         //判断数据是否收齐
{
    int section_all_length;
    int section_number;
}SDT_all_Data;


typedef struct BAT_section_Data     //存储一个 section 包的数据
{
    int section_number;
    int section_length;
    unsigned char BAT_Data[];
}BAT_section_Data;

typedef struct BAT_all_Data         //判断数据是否收齐
{
    int section_all_length;
    int section_number;
}BAT_all_Data;


typedef struct SDT_packet_header
{
    unsigned int table_id                           : 8;
    unsigned int section_systax_indicator           : 1;        //固定为 ‘1’
    unsigned int reserved_future_use1               : 1;        // ‘0’
    unsigned int reserved_1                         : 2;        //
    unsigned int section_length                     :12;        //这个section的长度
    unsigned int transport_stream_id                :16;
    unsigned int reserved_2                         : 2;
    unsigned int version_number                     : 5;        //若该值有变化，版本号加一，
    unsigned int current_next_indicator             : 1;        //值为 1 该PAT表可用，若为 0 则表示这个表不可用，要等下个表
    unsigned int section_number                     : 8;
    unsigned int last_secton_number                 : 8;
    unsigned int original_nerwork_id                :16;
    unsigned int reserved_future_use2               : 8;

}SDT_packet_header;


typedef struct BAT_packet_header
{
    unsigned int table_id                           : 8;
    unsigned int section_systax_indicator           : 1;        //固定为 ‘1’
    unsigned int reserved_future_use1               : 1;
    unsigned int reserved_1                         : 2;
    unsigned int section_length                     :12;        //这个section的长度
    unsigned int bouquet_id                         :16;
    unsigned int reserved_2                         : 2;
    unsigned int version_number                     : 5;        //若该值有变化，版本号加一，
    unsigned int current_next_indicator             : 1;        //值为 1 该PAT表可用，若为 0 则表示这个表不可用，要等下个表
    unsigned int section_number                     : 8;        //第一个 section_number 为 0X00 ，每增加一个 section，section_number 加一
    unsigned int last_secton_number                 : 8;        //最后一个 section 的 section_number
    unsigned int reserved_future_use2               : 4;
    unsigned int bouquet_descriptors_length         :12;
    unsigned int reserved_future_use3               : 4;
    unsigned int transport_stream_loop_length       :12;

}BAT_packet_header;





int TS_SDT_Analyse(unsigned char *packetbuffer, int package_length);
void shift_TS_SDT_data(untreated_data* (*untreated_data_Path), unsigned int payload_unit_start_indicator);
int Analyse_actual_SDT(untreated_data **untreated_data_Path, int k);
int Analyse_other_SDT(unsigned char* SDT_actual_Data);
int Analyse_BAT(untreated_data **untreated_data_Path, int k);
void Import_SDT_head(unsigned char* SDT_actual_Data,SDT_packet_header *SDTpacket_header, int j);
void printf_SDT_head(SDT_packet_header *SDTpacket_header);
void fprintf_SDT_head(SDT_packet_header *SDTpacket_header, FILE *fp);
void Import_BAT_head(unsigned char* BAT_Data, BAT_packet_header *BATpacket_header, int j);
void printf_BAT_head(BAT_packet_header *BATpacket_header);
void fprintf_BAT_head(BAT_packet_header *BATpacket_header, FILE *fp);

#endif // TS_SDT_H
