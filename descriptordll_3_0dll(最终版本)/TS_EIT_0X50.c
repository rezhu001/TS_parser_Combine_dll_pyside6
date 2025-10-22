#include "TS_EIT_0X50.h"
#include "TS_EIT.h"

static int first_get_service_id_sign = 1;


EIT_packet_header EITpacket_header;
EIT_0X50_event EIT0X50_event = { 0 };



EIT_50_Section_data *EIT_50_Section_data_Path = NULL;
EIT_50_service_id EIT50_service_id = {0};
EIT_50_all_data EIT_50_all_data_Path = {0};


int Analyse_50_EIT(EIT_Package_data ** EIT_Package_data_path, int k, int package_length)
{
    if(1 == k)  //首包
    {
        memset(&EITpacket_header, 0, sizeof (EIT_packet_header));   //清结构体
        Import_EIT_head((*EIT_Package_data_path)->EIT_Package_data, &EITpacket_header, 0);

        for(i = 0; i < EIT50_service_id.existed_servise_id_number; i++)
        {
            if(EIT50_service_id.service_id_array[i] == EITpacket_header.service_id)
            {
                if(EIT50_service_id.service_id_section_full_collection_sign[i] == 1)
                {
                    //printf("\n!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n");
                    //printf("all EIT 0X50 is ok !!!!!!!!!!!!!!!!!\n\n");

                    return 1;
                }
            }
        }


        switch (first_get_service_id_sign)
        {
            case 1:
            {
                EIT50_service_id.service_id = EITpacket_header.service_id;
                memset(&EIT_50_all_data_Path, 0, sizeof (EIT_50_all_data_Path));


                if(EITpacket_header.section_number != 0)
                {
                    first_get_service_id_sign = 1;
                    return 0;   // 该包丢弃
                }
                first_get_service_id_sign = 0;

                break;
            }
            case 0:
            {
                if(EIT50_service_id.service_id == EITpacket_header.service_id)
                {
                    //若相同，则判断这个 service_id 的 serction 是否收齐
                    if(EIT_50_all_data_Path.section_all_number == (EIT_50_all_data_Path.section_number - 8))    //这里是以 8 为单位递增的
                    {
                        //收齐了
                        free(*EIT_Package_data_path);
                        *EIT_Package_data_path = NULL;

                        free(EIT_50_Section_data_Path);     //释放内存，给下一个 service_id 使用
                        EIT_50_Section_data_Path = NULL;
                        memset(&EITpacket_header, 0, sizeof (EITpacket_header));
                        memset(&EIT_50_all_data_Path, 0, sizeof (EIT_50_all_data_Path));

                        return 1;   //已经收齐，返回
                    }
                    else
                    {
                        //若没收齐，则开始收
                        break;
                    }
                }
                else
                {
                    //若不同直接舍弃，等之后在收
                    //printf("\nservice_id  is change    (Analyse_4E_EIT) \n\n");
                    return 0;   // service_id 不同，该包丢弃，返回
                }
                break;
            }
        }

        //printf_EIT_head(EITpacket_header);

        EIT_50_Section_data_Path = malloc(sizeof (EIT_50_Section_data) + (EITpacket_header.section_length + 3)*sizeof (unsigned char));
        if (EIT_50_Section_data_Path == NULL)
        {
            return 0;
        }
        EIT_50_all_data_Path.section_all_number = EITpacket_header.last_secton_number;

        //判断首包是不是直接就是一个 section
        switch (EITpacket_header.section_length > ((* EIT_Package_data_path)->package_data_length - 5)? 1:0)
        {
            case 0:     //恰好就是一个完整的 section
            {
                EIT_50_all_data_Path.section_number += 8;
                memcpy((EIT_50_Section_data_Path)->EIT_50_Section_data, (*EIT_Package_data_path)->EIT_Package_data, EITpacket_header.section_length + 3);
                (EIT_50_Section_data_Path)->section_length = EITpacket_header.section_length + 3;
                (EIT_50_Section_data_Path)->section_number = EITpacket_header.section_number;

                break;
            }
            case 1:     //不够，需要后续包来组合
            {
                //将这个包所有的数据都存入 section_data[]
                memcpy((EIT_50_Section_data_Path)->EIT_50_Section_data, (*EIT_Package_data_path)->EIT_Package_data, (*EIT_Package_data_path)->package_data_length);
                (EIT_50_Section_data_Path)->section_length = (*EIT_Package_data_path)->package_data_length;
                (EIT_50_Section_data_Path)->section_number = EITpacket_header.section_number;

                //因为还没收齐，所以下一个包是这个包的继续数据，直接到次包处理

                break;
            }
        }
    }

    else if(0 == k) //次包
    {
        //判断是否收齐，不需要继续收集
        //code: 未写


        //判断还剩下多少size，
        int size = EITpacket_header.section_length + 3 - (EIT_50_Section_data_Path)->section_length;

        switch (( size > (package_length - 4))? 1:0 )
        {
            case 0: //说明收了这个包就收齐 section 了
            {
                EIT_50_all_data_Path.section_number += 8;     //收到的 section 数加 8
                //存储所有 section 数据
                memcpy((EIT_50_Section_data_Path->EIT_50_Section_data + EIT_50_Section_data_Path->section_length), (*EIT_Package_data_path)->EIT_Package_data, size);
                EIT_50_Section_data_Path->section_length = size + EIT_50_Section_data_Path->section_length;
                break;
            }
            case 1: //说明还需要后续包来组成 section
            {
                //将这个包所有的数据都存入 section_data[]
                memcpy((EIT_50_Section_data_Path->EIT_50_Section_data + EIT_50_Section_data_Path->section_length), (*EIT_Package_data_path)->EIT_Package_data, (*EIT_Package_data_path)->package_data_length);
                EIT_50_Section_data_Path->section_length = (*EIT_Package_data_path)->package_data_length + EIT_50_Section_data_Path->section_length;

                break;
            }
        }
    }

    Import_EIT_0X50_event(EIT_50_Section_data_Path->EIT_50_Section_data, &EIT0X50_event, 1);   //EIT event 写入

    if((EITpacket_header.section_length + 3) == EIT_50_Section_data_Path->section_length)
    {
        FILE* fp;
        int err = fopen_s(&fp, "EIT_0X50.txt", "a");
        if (err != 0) 
        {
            printf("Error opening file: %d\n", err);
            return 0;
        }
        if(NULL == fp)
        {
            printf("EIT_0X50 FILE not output");
            return 1;
        }

        

        printf_EIT_head(EITpacket_header);
        fprintf_EIT_head(EITpacket_header, fp);
        printf("service id = %d, section = %d is ok!    (Analyse_50_EIT) \n", EIT50_service_id.service_id, EIT_50_all_data_Path.section_number - 8);
        fprintf(fp, "service id = %d, section = %d is ok!    (Analyse_50_EIT) \n", EIT50_service_id.service_id, EIT_50_all_data_Path.section_number - 8);

        for(i = 0; i<(EIT_50_Section_data_Path->section_length); i++)
        {
            printf("0x%02x ", EIT_50_Section_data_Path->EIT_50_Section_data[i]);
            fprintf(fp, "0x%02x ", EIT_50_Section_data_Path->EIT_50_Section_data[i]);

        }
        printf("\n\n");
        fprintf(fp, "\n\n");
        fclose(fp);


        //将已经收齐的 service_id 的某个 section 存入
        EIT50_service_id.service_id_array[EIT50_service_id.existed_servise_id_number] = EIT50_service_id.service_id;    //service_id数组增加一个量
        EIT50_service_id.existed_serction_number[EIT50_service_id.existed_servise_id_number] += 8;

        //判断这个 service id 的所有 section 是否收齐
        if(EITpacket_header.section_number == EITpacket_header.last_secton_number)
        {
            EIT50_service_id.service_id_section_full_collection_sign[EIT50_service_id.existed_servise_id_number] = 1;
            printf("\n\n!!!!!!!!!!!!!!!service id = %d, section is all ok!    (Analyse_50_EIT) \n\n",EIT50_service_id.service_id);
            //EIT50_service_id.all_service_id_number++;     //总数增加一个

            EIT50_service_id.existed_servise_id_number++; //service id 访问 +1
            first_get_service_id_sign = 1;  //将下次访问视为首个首包
        }


        free(EIT_50_Section_data_Path);
        EIT_50_Section_data_Path = NULL;
        return 1;
    }


    //free(EIT_50_Section_data_Path);
    //EIT_50_Section_data_Path = NULL;
    return 3;   //到这里表示 section 没收齐，下个次包继续收 section
}

void Import_EIT_0X50_event(unsigned char* EIT_Package_data, EIT_0X50_event* EIT0X50_event, int j)
{


    EIT0X50_event->event_id = (EIT_Package_data[14] << 8) | EIT_Package_data[15];
    EIT0X50_event->start_time[0] = EIT_Package_data[16];
    EIT0X50_event->start_time[1] = EIT_Package_data[17];
    EIT0X50_event->start_time[2] = EIT_Package_data[18];
    EIT0X50_event->start_time[3] = EIT_Package_data[19];
    EIT0X50_event->start_time[4] = EIT_Package_data[20];
    EIT0X50_event->duration[0] = EIT_Package_data[21];
    EIT0X50_event->duration[1] = EIT_Package_data[22];
    EIT0X50_event->duration[2] = EIT_Package_data[23];
    //EIT0X50_event->running_status = EIT_Package_data[24];
    //EIT0X50_event->free_CA_mode = EIT_Package_data[24];
    EIT0X50_event->descriptors_loop_length = ((EIT_Package_data[24] & 0xf) << 8) | EIT_Package_data[25];

    if (1 == j)
    {
        printf_EIT0X50_event(* EIT0X50_event);
    }
    printf("EIT0X50_event.descriptors_loop_length  =  %d\n\n", EIT0X50_event->descriptors_loop_length);

    short_event_descriptor shortevent_descriptor = { 0 };
    shortevent_descriptor.descriptor_tag = EIT_Package_data[26];
    shortevent_descriptor.descriptor_length = EIT_Package_data[27];
    shortevent_descriptor.ISO_639_language_code = (EIT_Package_data[28] << 16) | (EIT_Package_data[29] << 8) | EIT_Package_data[30];
    shortevent_descriptor.event_name_length = EIT_Package_data[31];
    for (i = 0; i < shortevent_descriptor.event_name_length; i++)
    {
        shortevent_descriptor.event_name_char[i] = EIT_Package_data[32 + i];
    }

    if (1 == j)
    {
        printf_EIT_short_event_descriptor(shortevent_descriptor);
    }

    FILE* event_fp;
    int err = fopen_s(&event_fp, "EIT_0X50_event.txt", "a");
    if (err != 0)
    {
        printf("Error opening file: %d\n", err);
        return;
    }
    if (NULL == event_fp)
    {
        printf("EIT_0X4E_event FILE not output");
        return;
    }
    
    fprintf_EIT0X50_event(*EIT0X50_event, shortevent_descriptor, event_fp);
    fclose(event_fp);
}


void printf_EIT0X50_event(EIT_0X50_event EIT0X50_event)
{
    printf("EIT0X50_service_id.servise_id = 0x%02x\n", EIT50_service_id.service_id);
    printf("EIT0X50_event->event_id                 = 0x%02x  (printf_EIT_event) \n", EIT0X50_event.event_id);
    printf("EIT0X50_event->start_time               = 0x%02x ", EIT0X50_event.start_time[0]);
    printf("0x%02x ", EIT0X50_event.start_time[1]);
    printf("0x%02x ", EIT0X50_event.start_time[2]);
    printf("0x%02x ", EIT0X50_event.start_time[3]);
    printf("0x%02x  (printf_EIT_event) \n", EIT0X50_event.start_time[4]);
    printf("EIT0X50_event->duration                 = 0x%02x ", EIT0X50_event.duration[0]);
    printf("0x%02x ", EIT0X50_event.duration[1]);
    printf("0x%02x  (printf_EIT_event) \n", EIT0X50_event.duration[2]);
    printf("EIT0X50_event->descriptors_loop_length  = 0x%02x  (printf_EIT_event) \n", EIT0X50_event.descriptors_loop_length);

    printf("\n");
}


void fprintf_EIT0X50_event(EIT_0X50_event EIT0X50_event, short_event_descriptor shortevent_descriptor, FILE* event_fp)
{
    fprintf(event_fp, "EIT0X50_service_id.servise_id = 0x%02x\n", EIT50_service_id.service_id);
    fprintf(event_fp, "EIT0X50_event->event_id = 0x%02x\n", EIT0X50_event.event_id);
    fprintf(event_fp, "EIT0X50_event->MJD = 0x%02x", EIT0X50_event.start_time[0]);
    fprintf(event_fp, "%02x\n", EIT0X50_event.start_time[1]);
    fprintf(event_fp, "EIT0X4E_event->UTC = 0x%02x", EIT0X50_event.start_time[2]);
    fprintf(event_fp, "%02x", EIT0X50_event.start_time[3]);
    fprintf(event_fp, "%02x \n", EIT0X50_event.start_time[4]);
    fprintf(event_fp, "EIT0X50_event->duration = 0x%02x", EIT0X50_event.duration[0]);
    fprintf(event_fp, "%02x", EIT0X50_event.duration[1]);
    fprintf(event_fp, "%02x \n", EIT0X50_event.duration[2]);
    fprintf(event_fp, "EIT0X50_event->descriptors_loop_length = 0x%02x\n", EIT0X50_event.descriptors_loop_length);

    fprintf(event_fp, "\n");

    fprintf(event_fp, "short event descriptor.descriptor_tag = 0x%02x\n", shortevent_descriptor.descriptor_tag);
    fprintf(event_fp, "short event descriptor.descriptor_length = 0x%02x\n", shortevent_descriptor.descriptor_length);
    fprintf(event_fp, "short event descriptor.ISO_639_language_code = 0x%02x\n", shortevent_descriptor.ISO_639_language_code);
    fprintf(event_fp, "short event descriptor.event_name_length = 0x%02x\n", shortevent_descriptor.event_name_length);
    fprintf(event_fp, "short event descriptor.event_name_char = 0x");
    for (i = 0; i < shortevent_descriptor.event_name_length; i++)
    {
        fprintf(event_fp, "%02x", shortevent_descriptor.event_name_char[i]);
    }
    fprintf(event_fp, "\n\n");
}
