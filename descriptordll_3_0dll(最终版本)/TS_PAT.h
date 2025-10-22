#ifndef TS_PAT_H
#define TS_PAT_H

#include "TS_public.h"


//PAT_packet_header,PAT包头结构体构建
typedef struct PAT_packet_header
{
    unsigned int table_id                           : 8;        //PAT必须是0X00
    unsigned int section_systax_indicator           : 1;        //固定为 ‘1’
    unsigned int zero                               : 1;        // ‘0’
    unsigned int reserved_1                         : 2;        //
    unsigned int section_length                     :12;        //这个section的长度
    unsigned int transport_stream_id                :16;        //TS识别号
    unsigned int reserved_2                         : 2;        //TS识别号
    unsigned int version_number                     : 5;        //若该值有变化，版本号加一，
    unsigned int current_next_indicator             : 1;        //值为 1 该PAT表可用，若为 0 则表示这个表不可用，要等下个表
    unsigned int section_number                     : 8;        //第一个 section_number 为 0X00 ，每增加一个 section，section_number 加一
    unsigned int last_secton_number                 : 8;        //最后一个 section 的 section_number

    //节目表单先搁置


}PAT_packet_header;

//柔性数组，用于保存PAT_PMT_PID_Data的结构体：
typedef struct PAT_PMT_Data
{
    int section_all_length;
    unsigned char PAT_PMT_Data[];
}PAT_PMT_Data;

//PAT表格结构体：
typedef struct PAT_table_Data
{
    unsigned int program_number            :16;
    unsigned int reserved                  :3;
    unsigned int network_id                :13;
}PAT_table_Data;




//int Parese_TS_Package_PAT(FILE *file_handle, int file_size);
int TS_PAT_Analyse(unsigned char *packetbuffer, int package_length);
//int PAT_Data_Anaylse(unsigned char *PAT_Data);

void printf_PAT_Data(PAT_packet_header PATpacket_header, FILE* fp);
void shift_TS_PAT_data(PAT_PMT_Data* (*Pat_Pmt_Data_Path), unsigned int payload_unit_start_indicator);
void Import_PAT_head(unsigned char *PAT_Data, PAT_packet_header* PATpacket_header, int i);
void truncature_package_get_section1(PAT_PMT_Data* (*Pat_Pmt_Data_Path), int section_length);
void Parsing_PAT_table(PAT_PMT_Data* Pat_Pmt_Data_Path);
void printf_PAT_table_data(PAT_table_Data PAT_Table, int output, FILE *fp);

#endif // TS_PAT_H
