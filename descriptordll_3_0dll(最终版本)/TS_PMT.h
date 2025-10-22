#ifndef TS_PMT_H
#define TS_PMT_H

#include "TS_public.h"



//创建对应结构体
typedef struct PMT_Data
{
    int Program_number;
    int PMT_PID;
    int section_all_length;
    unsigned char PMT_Data[];
}PMT_Data;


typedef struct PMT_packet_header
{
    unsigned int table_id                           : 8;        //PAT必须是0X00
    unsigned int section_systax_indicator           : 1;        //固定为 ‘1’
    unsigned int zero                               : 1;        // ‘0’
    unsigned int reserved_1                         : 2;        //
    unsigned int section_length                     :12;        //这个section的长度
    unsigned int program_number                     :16;        //TS识别号
    unsigned int reserved_2                         : 2;        //TS识别号
    unsigned int version_number                     : 5;        //若该值有变化，版本号加一，
    unsigned int current_next_indicator             : 1;        //值为 1 该PAT表可用，若为 0 则表示这个表不可用，要等下个表
    unsigned int section_number                     : 8;        //第一个 section_number 为 0X00 ，每增加一个 section，section_number 加一
    unsigned int last_secton_number                 : 8;        //最后一个 section 的 section_number
    unsigned int reserved_3                         : 3;        //
    unsigned int PCR_PID                            :13;        //PCR（节目参考时钟）所在 TS 的 PID
    unsigned int reserved_4                         : 4;        //
    unsigned int program_info_length                :12;        //节目信息长度
//    unsigned int crc                                :32;        //CRC

    //program_info_length 之后是 N 个描述符结构，但一般可以忽略，这个字段就代表描述符总的长度，单位为Bytes
}PMT_packet_header;



typedef struct PMT_components
{
    unsigned int stream_type                            :8;         //流类型，标志是Video还是Audio
    unsigned int reserved1                              :3;
    unsigned int elementary_PID                         :13;        //
    unsigned int reserved2                              :4;
    unsigned int ES_info_length                         :12;        //
    unsigned int stream_tpye_number;                    //表示有几个 components

    unsigned char descriptor_data[];                    //柔性数组

}PMT_components;

//struct PMT_stream_type_alone
//{
//    //还在构建中，可能会采用结构体数组
//
//
//};











//马赛克描述符    mosic_descriptor    tag_value: 0x51
struct mosic_descriptor
{
    char descriptor_tag                             :8;         //描述符标签
    char descriptor_length                          :8;         //描述符长度
    char mosaic_entry_point                         :1;         //马赛克入口点
    char number_of_horizontal_elementary_cells      :3;         //水平基本单元数
    char reserved_future_use                        :1;         //
    char number_of_betical_elementary_cells         :3;         //垂直基本单元数

    //循环基本单元标识符


    char cell_linkage_info                          :8;
    //搁置中
};







void shift_PMT_data(PMT_Data* (*PMT_Data_path), unsigned int payload_unit_start_indicator);
int TS_PMT_Analyse(int PMT_PID,int Program_number, unsigned char *packetbuffer, int package_length, int num);
void Import_PMT_head(unsigned char *PMT_Data, PMT_packet_header* PMTpacket_header, int i);
void printf_PMT_Data(PMT_packet_header PATpacket_header);
void fprintf_PMT_Data(PMT_packet_header PATpacket_header, FILE *fp);
void truncature_package_get_section2(PMT_Data* (*Pmt_Data_Path), int section_length);


void analysis_PMT_descriptor1(unsigned char* descriptor1, int program_info_length);
void analysis_PMT_descriptor2(unsigned char* components_data, int components_data_size);
void Resize_descriptor_data(PMT_components* (*PMTcomponents), unsigned int ES_info_length);
void printf_PMT_components(PMT_components* PMTcomponents, int output_bit_data);

#endif // TS_PMT_H
