#ifndef TS_EIT_0X50_H
#define TS_EIT_0X50_H

#include "TS_EIT.h"

//0X50所使用的结构体
typedef struct EIT_50_service_id
{
    int service_id;
    int service_id_array[20];                           //存储service_id
    int service_id_section_full_collection_sign[20];    //收齐标志，收齐为 1
    int existed_serction_number[20];                    //service_id 每个section总体数量
    int service_id_version_number[20];                  //service_id 的版本号
    //int current_service_id_number;                      //当前访问角标
    int existed_servise_id_number;                      //已经收集的 service_id 的数量，用于访问
}EIT_50_service_id;


typedef struct EIT_50_Section_data
{
    int section_number;
    int section_length;
    unsigned char EIT_50_Section_data[];
}EIT_50_Section_data;


typedef struct EIT_50_all_data         //判断数据是否收齐
{
    int section_all_number;
    int section_number;
}EIT_50_all_data;


typedef struct EIT_0X50_event
{
    unsigned int event_id : 16;   //事件id， 理解为每个节目名
    unsigned int start_time[5];                     //开始时间，为 MJD + UTC 时间
    unsigned int duration[3];                       //持续时间，为 UTC 时间
    unsigned int running_status : 3;    //定义事件状态，对于NVOD引用事件，运行状态设置为 "0"
    unsigned int free_CA_mode : 1;    //当设置为 0 时，这个字段表示事件的所有组件没有乱码， 为 1 时，表示对一个或多个流的访问由 CA 控制
    unsigned int descriptors_loop_length : 12;   //描述符长度，给出了描述符的总长度

}EIT_0X50_event;







void printf_EIT0X50_event(EIT_0X50_event EIT0X50_event);
int Analyse_50_EIT(EIT_Package_data ** EIT_Package_data_path, int k, int package_length);
void Import_EIT_0X50_event(unsigned char* EIT_Package_data, EIT_0X50_event* EIT0X50_event, int j);
void fprintf_EIT0X50_event(EIT_0X50_event EIT0X50_event, short_event_descriptor shortevent_descriptor, FILE* event_fp);

#endif // TS_EIT_0X50_H
