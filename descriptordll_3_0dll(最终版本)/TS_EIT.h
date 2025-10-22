#ifndef TS_EIT_H
#define TS_EIT_H

#include "TS_public.h"
#include "descriptor.h"

//0X4E所使用的结构体
typedef struct EIT_0X4E_service_id
{
    int servise_id;
    int service_id_array[20];               // service_id 存放位置      //service id 最大为256
    int service_id_section_all[20];         //对应的 service_id 已经不用在收了
    int existed_serction_number[20];        //对应 service_id 的已收集的 section 总数
    int all_service_id_number;              //总共的 service_id 总数
    int existed_servise_id_number;          //已经收集的 service_id 的数量用于访问角标
}EIT_0X4E_service_id;

typedef struct EIT_4E_Section_data
{
    int section_number;
    int section_length;     //是所有的section数据长度
    unsigned char EIT_4E_Section_data[];
}EIT_4E_Section_data;

typedef struct EIT_4E_all_data         //判断数据是否收齐
{
    int section_all_number;
    int section_number;
}EIT_4E_all_data;





















//EIT表公用结构体
typedef struct EIT_Package_data
{
    unsigned int package_data_length;
    unsigned char EIT_Package_data[];
}EIT_Package_data;

typedef struct EIT_packet_header
{
    unsigned int table_id                           : 8;
    unsigned int section_systax_indicator           : 1;
    unsigned int reserved_future_use1               : 1;
    unsigned int reserved_1                         : 2;
    unsigned int section_length                     :12;
    unsigned int service_id                         :16;
    unsigned int reserved_2                         : 2;
    unsigned int version_number                     : 5;
    unsigned int current_next_indicator             : 1;
    unsigned int section_number                     : 8;
    unsigned int last_secton_number                 : 8;
    unsigned int transport_stream_id                :16;
    unsigned int original_nerwork_id                :16;
    unsigned int segment_last_section_number        : 8;
    unsigned int last_tabale_id                     : 8;

}EIT_packet_header;

typedef struct EIT_0X4E_event
{
    unsigned int event_id                   : 16;   //事件id， 理解为每个节目名
    unsigned int start_time[5];                     //开始时间，为 MJD + UTC 时间
    unsigned int duration[3];                       //持续时间，为 UTC 时间
    unsigned int running_status             : 3;    //定义事件状态，对于NVOD引用事件，运行状态设置为 "0"
    unsigned int free_CA_mode               : 1;    //当设置为 0 时，这个字段表示事件的所有组件没有乱码， 为 1 时，表示对一个或多个流的访问由 CA 控制
    unsigned int descriptors_loop_length    : 12;   //描述符长度，给出了描述符的总长度

}EIT_0X4E_event;



int  TS_EIT_Analyse(unsigned char *packetbuffer, int package_length);
void shift_TS_EIT_data(EIT_Package_data* (*EIT_Package_data_path), unsigned int payload_unit_start_indicator);

void Import_EIT_head(unsigned char* EIT_Package_data, EIT_packet_header *EITpacket_header, int j);

void Import_EIT_0X4E_event(unsigned char* EIT_Package_data, EIT_0X4E_event* EIT0X4E_event, short_event_descriptor* shortevent_descriptor, int j);
void printf_EIT_head(EIT_packet_header NIT_packetheader);
void printf_EIT0X4E_event(EIT_0X4E_event EIT0X4E_event);

void printf_EIT_short_event_descriptor(short_event_descriptor shortevent_descriptor);
void fprintf_EIT_head(EIT_packet_header EITpacket_header, FILE *fp);

void fprintf_EIT0X4E_event(EIT_0X4E_event EIT0X4E_event, FILE* event_fp);


#endif // TS_EIT_H
