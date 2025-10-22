#include "TS_EIT.h"
#include "TS_EIT_0X50.h"

extern PMT_PID PMT_PID_Data;
extern int packagenum;
static int first_get_service_id_sign = 1;  //首个service_id判断标志
int continue_accept_4E_or_50_sign = 0;    //下一个包为 4e 50 次包标志位
//为 1 则收齐了，下一个包不是次包
//为 2 则是 4E 没收齐，下一个次包进入 4E 分析函数
//为 3 则是 50 没收齐，下一个次包进入 50 分析函数


EIT_Package_data *EIT_Package_data_path = NULL;
EIT_packet_header EITpacket_header = { 0 };
EIT_0X4E_event EIT0X4E_event = { 0 };
short_event_descriptor shortevent_descriptor = { 0 };


EIT_4E_Section_data *EIT_4E_Section_data_Path = NULL;
EIT_0X4E_service_id EIT0X4E_service_id = {0};
EIT_4E_all_data EIT_4E_all_data_Path = {0};


// 0X50 数据结构体指针数组：
EIT_50_Section_data *EIT_50_Section_data_path[20] = {NULL};


int TS_EIT_Analyse(unsigned char *packetbuffer, int package_length)
{
    TS_packet_header TSpackethead = {0};
    Import_package_head(&TSpackethead, packetbuffer,0);

    if(0x0012 != TSpackethead.PID)
        return 0;
    if(package_length > 204)
        return 0;

    EIT_Package_data_path = malloc(sizeof (EIT_Package_data) + package_length * sizeof (unsigned char));
    memcpy(EIT_Package_data_path->EIT_Package_data, packetbuffer, package_length);
    EIT_Package_data_path->package_data_length = package_length;
    shift_TS_EIT_data(&EIT_Package_data_path, TSpackethead.payload_unit_start_indicator);

    //判断是否为首包
    if(1 == TSpackethead.payload_unit_start_indicator)
    {
        unsigned int table_id = EIT_Package_data_path->EIT_Package_data[0];
        switch (table_id)
        {
            case 0x4e:
            {
                //continue_accept_4E_or_50_sign =
                Analyse_4E_EIT(&EIT_Package_data_path, 1);
                //printf("find 0x4e EIT           (TS_EIT_Analyse) \n");
                break;
            }
            case 0x50:
            {

                continue_accept_4E_or_50_sign = Analyse_50_EIT(&EIT_Package_data_path, 1, package_length);
                //printf("find 0x50 EIT           (TS_EIT_Analyse) \n");
                break;
            }

        }
    }
    else if (0 == TSpackethead.payload_unit_start_indicator)    //次包
    {
        switch (continue_accept_4E_or_50_sign)
        {
            case 0:
            {
                //舍弃了，下个包重新收
                break;
            }
            case 1:
            {
                //收齐 section 了，下一个包重新收
                break;
            }
            case 2:
            {   
                //4E不会收不齐的，因为它表示了 P F ，所以每个 section 只带有一个 event ，也就是说，一个包就收齐了一个section，所以不需要次包判断
                // 4E 上个 section 没收齐，下个次包进入 4E 分析函数
                //continue_accept_4E_or_50_sign =
                //Analyse_4E_EIT(&EIT_Package_data_path, 0, package_length);
                //printf("find 0x50 EIT \n");
                break;
            }
            case 3:
            {
                // 50 上个 section 没收齐，下个次包进入 50 分析函数
                continue_accept_4E_or_50_sign = Analyse_50_EIT(&EIT_Package_data_path, 0, package_length);
                //printf("find 0x50 EIT \n");
                break;
            }
        }
    }

    free(EIT_Package_data_path);
    return 1;
}



// EIT_0X4E 的具体分析
int Analyse_4E_EIT(EIT_Package_data ** EIT_Package_data_path, int k)
{
    if(1 == k)  //首包
    {
        memset(&EITpacket_header, 0, sizeof (EIT_packet_header));   //清结构体
        Import_EIT_head((*EIT_Package_data_path)->EIT_Package_data, &EITpacket_header, 0);  //EIT包头写入
        

        //printf("packange_number is %d    (Analyse_4E_EIT) \n", packagenum);

        for(i = 0; i < EIT0X4E_service_id.existed_servise_id_number; i++)
        {
            if(EIT0X4E_service_id.service_id_array[i] == EITpacket_header.service_id)
            {
                if(EIT0X4E_service_id.service_id_section_all[i] == 1)
                {
                    //printf("\n!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n");
                    //printf("all EIT 0X4E is ok !!!!!!!!!!!!!!!!!\n\n");
                    //收齐了就直接返回，不需要再次收
                    return 1;
                }
            }
        }


        switch (first_get_service_id_sign)
        {
            case 1:     //首次首包处理
            {
                EIT0X4E_service_id.servise_id =  EITpacket_header.service_id;   //当前收集 section 的 service_id
                memset(&EIT_4E_all_data_Path, 0, sizeof (EIT_4E_all_data_Path));
                first_get_service_id_sign = 0;      //此后将不在是首次得到 service_id
                break;
            }
            case 0:     //非首次的 首包处理
            {
                //判断收集中的 service_id 和新得到的 service_id 是否相同
                if(EIT0X4E_service_id.servise_id == EITpacket_header.service_id)
                {
                    //若相同，则判断这个 service_id 的 serction 是否收齐
                    if(EIT_4E_all_data_Path.section_all_number == (EIT_4E_all_data_Path.section_number -1))
                    {
                        //收齐了
                        free(*EIT_Package_data_path);
                        *EIT_Package_data_path = NULL;

                        free(EIT_4E_Section_data_Path);     //释放内存，给下一个 service_id 使用
                        EIT_4E_Section_data_Path = NULL;
                        memset(&EITpacket_header, 0, sizeof (EITpacket_header));
                        memset(&EIT_4E_all_data_Path, 0, sizeof (EIT_4E_all_data_Path));

                        return 1;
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
                    return 1;
                }
                break;
            }
        }

        //printf_EIT_head(EITpacket_header);

        EIT_4E_Section_data_Path = malloc(sizeof (EIT_4E_Section_data) + (EITpacket_header.section_length + 3)*sizeof (unsigned char));
        if (EIT_4E_Section_data_Path == NULL)
        {
            return 0;
        }
        EIT_4E_all_data_Path.section_all_number = EITpacket_header.last_secton_number;

        switch (EITpacket_header.section_length > ((* EIT_Package_data_path)->package_data_length - 5)? 1:0)
        {
            case 0:
            {
                EIT_4E_all_data_Path.section_number++;
                memcpy((EIT_4E_Section_data_Path)->EIT_4E_Section_data, (*EIT_Package_data_path)->EIT_Package_data, EITpacket_header.section_length + 3);
                (EIT_4E_Section_data_Path)->section_length = EITpacket_header.section_length + 3;
                (EIT_4E_Section_data_Path)->section_number = EITpacket_header.section_number;

                break;
            }
            case 1:
            {
                //将这个包所有的数据都存入 section_data[]
                memcpy((EIT_4E_Section_data_Path)->EIT_4E_Section_data, (*EIT_Package_data_path)->EIT_Package_data, (*EIT_Package_data_path)->package_data_length);
                (EIT_4E_Section_data_Path)->section_length = (*EIT_Package_data_path)->package_data_length;
                (EIT_4E_Section_data_Path)->section_number = EITpacket_header.section_number;

                //因为还没收齐，所以下一个包是这个包的继续数据，直接到次包处理
                break;
            }
        }

    }

    else if(0 == k) //若为次包
    {
        //根本没有次包，欸嘿~
    }

    if((EITpacket_header.section_length + 3) == EIT_4E_Section_data_Path->section_length)
    {
        FILE* fp;
        int err = fopen_s(&fp, "EIT_0X4E.txt", "a");
        if (err != 0)
        {
            printf("Error opening file: %d\n", err);
            return 0;
        }
        if(NULL == fp)
        {
            printf("EIT_0X4E FILE not output");
            return 1;
        }

        Import_EIT_0X4E_event((*EIT_Package_data_path)->EIT_Package_data, &EIT0X4E_event, &shortevent_descriptor, 1);   //EIT event 写入



        printf_EIT_head(EITpacket_header);
        fprintf_EIT_head(EITpacket_header, fp);

        printf("service id = %d, section = %d is ok!    (Analyse_4E_EIT) \n", EIT0X4E_service_id.servise_id, EIT_4E_all_data_Path.section_number -1);
        fprintf(fp, "service id = %d, section = %d is ok!    (Analyse_4E_EIT) \n", EIT0X4E_service_id.servise_id, EIT_4E_all_data_Path.section_number -1);

        for(i = 0; i<(EIT_4E_Section_data_Path->section_length); i++)
        {
            printf("0x%02x ", EIT_4E_Section_data_Path->EIT_4E_Section_data[i]);
            fprintf(fp, "0x%02x ", EIT_4E_Section_data_Path->EIT_4E_Section_data[i]);

        }
        printf("\n\n");
        fprintf(fp, "\n\n");
        fclose(fp);

        //将已经收齐的 service_id 的某个 section 存入
        EIT0X4E_service_id.service_id_array[EIT0X4E_service_id.existed_servise_id_number] = EIT0X4E_service_id.servise_id;    //service_id数组增加一个量
        EIT0X4E_service_id.existed_serction_number[EIT0X4E_service_id.existed_servise_id_number] += 1;

        //判断这个 service id 的所有 section 是否收齐
        if(EIT0X4E_service_id.existed_serction_number[EIT0X4E_service_id.existed_servise_id_number] -1 == EITpacket_header.last_secton_number)
        {
            EIT0X4E_service_id.service_id_section_all[EIT0X4E_service_id.existed_servise_id_number] = 1;
            EIT0X4E_service_id.all_service_id_number++;     //总数增加一个
            EIT0X4E_service_id.existed_servise_id_number++; //service id 访问 +1
            first_get_service_id_sign = 1;  //将下次访问视为首个首包
        }



        free(EIT_4E_Section_data_Path);
        EIT_4E_Section_data_Path = NULL;
    }

    free(EIT_4E_Section_data_Path);
    EIT_4E_Section_data_Path = NULL;
    return 1;
}


void Import_EIT_head(unsigned char* EIT_Package_data, EIT_packet_header *EITpacket_header, int j)
{
    EITpacket_header->table_id                  =   EIT_Package_data[0];
    EITpacket_header->section_systax_indicator  =  (EIT_Package_data[1] >> 7) & 0x1;
    EITpacket_header->section_length            = ((EIT_Package_data[1]&0xf) << 8) | EIT_Package_data[2];
    EITpacket_header->service_id                =  (EIT_Package_data[3] << 8) | EIT_Package_data[4];
    EITpacket_header->version_number            =  (EIT_Package_data[5] >> 1) & 0x1f;
    EITpacket_header->current_next_indicator    =   EIT_Package_data[5] & 0x1;
    EITpacket_header->section_number            =   EIT_Package_data[6];
    EITpacket_header->last_secton_number        =   EIT_Package_data[7];
    EITpacket_header->transport_stream_id       =  (EIT_Package_data[8] << 8) | EIT_Package_data[9];
    EITpacket_header->original_nerwork_id       = (EIT_Package_data[10] << 8) | EIT_Package_data[11];
    EITpacket_header->segment_last_section_number = EIT_Package_data[12];
    EITpacket_header->last_tabale_id            = EIT_Package_data[13];

    
    if(1 == j)
    {
        printf_EIT_head(*EITpacket_header);
    }

}

void Import_EIT_0X4E_event(unsigned char* EIT_Package_data, EIT_0X4E_event* EIT0X4E_event, short_event_descriptor* shortevent_descriptor, int j)
{
    EIT0X4E_event->event_id         = (EIT_Package_data[14] << 8) | EIT_Package_data[15];
    EIT0X4E_event->start_time[0]    = EIT_Package_data[16];
    EIT0X4E_event->start_time[1]    = EIT_Package_data[17];
    EIT0X4E_event->start_time[2]    = EIT_Package_data[18];
    EIT0X4E_event->start_time[3]    = EIT_Package_data[19];
    EIT0X4E_event->start_time[4]    = EIT_Package_data[20];
    EIT0X4E_event->duration[0]      = EIT_Package_data[21];
    EIT0X4E_event->duration[1]      = EIT_Package_data[22];
    EIT0X4E_event->duration[2]      = EIT_Package_data[23];
    //EIT0X4E_event->running_status = EIT_Package_data[24];
    //EIT0X4E_event->free_CA_mode = EIT_Package_data[24];
    EIT0X4E_event->descriptors_loop_length = ((EIT_Package_data[24] & 0xf) << 8) | EIT_Package_data[25];

    if (1 == j)
    {
        printf_EIT0X4E_event(* EIT0X4E_event);
    }
    printf("EIT0X4E_event.descriptors_loop_length  =  %d\n\n", EIT0X4E_event->descriptors_loop_length);
    shortevent_descriptor->descriptor_tag           = EIT_Package_data[26];
    shortevent_descriptor->descriptor_length        = EIT_Package_data[27];
    shortevent_descriptor->ISO_639_language_code    = (EIT_Package_data[28] << 16) | (EIT_Package_data[29] << 8) | EIT_Package_data[30];
    shortevent_descriptor->event_name_length        = EIT_Package_data[31];
    for(i = 0; i < shortevent_descriptor->event_name_length; i++)
    {
        shortevent_descriptor->event_name_char[i] = EIT_Package_data[32 + i];
    }

    if (1 == j)
    {
        printf_EIT_short_event_descriptor(*shortevent_descriptor);
    }

    FILE* event_fp;
    int err = fopen_s(&event_fp, "EIT_0X4E_event.txt", "a");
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

    fprintf_EIT0X4E_event(*EIT0X4E_event, event_fp);
    fclose(event_fp);
}

void fprintf_EIT0X4E_event(EIT_0X4E_event EIT0X4E_event, FILE* event_fp)
{
    fprintf(event_fp, "EIT0X4E_service_id.servise_id = 0x%02x\n", EIT0X4E_service_id.servise_id);
    fprintf(event_fp, "EIT0X4E_event->event_id = 0x%02x\n", EIT0X4E_event.event_id);
    fprintf(event_fp, "EIT0X4E_event->MJD = 0x%02x", EIT0X4E_event.start_time[0]);
    fprintf(event_fp, "%02x\n", EIT0X4E_event.start_time[1]);
    fprintf(event_fp, "EIT0X4E_event->UTC = 0x%02x", EIT0X4E_event.start_time[2]);
    fprintf(event_fp, "%02x", EIT0X4E_event.start_time[3]);
    fprintf(event_fp, "%02x \n", EIT0X4E_event.start_time[4]);
    fprintf(event_fp, "EIT0X4E_event->duration = 0x%02x", EIT0X4E_event.duration[0]);
    fprintf(event_fp, "%02x", EIT0X4E_event.duration[1]);
    fprintf(event_fp, "%02x \n", EIT0X4E_event.duration[2]);
    fprintf(event_fp, "EIT0X4E_event->descriptors_loop_length = 0x%02x\n", EIT0X4E_event.descriptors_loop_length);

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

void printf_EIT0X4E_event(EIT_0X4E_event EIT0X4E_event)
{
    printf("EIT0X4E_event->event_id                 = 0x%02x  (printf_EIT_event) \n", EIT0X4E_event.event_id);
    printf("EIT0X4E_event->start_time               = 0x%02x ", EIT0X4E_event.start_time[0]);
    printf("0x%02x ", EIT0X4E_event.start_time[1]);
    printf("0x%02x ", EIT0X4E_event.start_time[2]);
    printf("0x%02x ", EIT0X4E_event.start_time[3]);
    printf("0x%02x  (printf_EIT_event) \n", EIT0X4E_event.start_time[4]);
    printf("EIT0X4E_event->duration                 = 0x%02x ", EIT0X4E_event.duration[0]);
    printf("0x%02x ", EIT0X4E_event.duration[1]);
    printf("0x%02x  (printf_EIT_event) \n", EIT0X4E_event.duration[2]);
    printf("EIT0X4E_event->descriptors_loop_length  = 0x%02x  (printf_EIT_event) \n", EIT0X4E_event.descriptors_loop_length);

    printf("\n");
}

void printf_EIT_short_event_descriptor(short_event_descriptor shortevent_descriptor)
{
    printf("shortevent_descriptor.descriptor_tag            =  0x%02x  (short_event_descriptor) \n", shortevent_descriptor.descriptor_tag);
    printf("shortevent_descriptor.descriptor_length         =  0x%02x  (short_event_descriptor) \n", shortevent_descriptor.descriptor_length);
    printf("shortevent_descriptor.ISO_639_language_code     =  0x%02x  (short_event_descriptor) \n", shortevent_descriptor.ISO_639_language_code);
    printf("shortevent_descriptor.event_name_length         =  0x%02x  (short_event_descriptor) \n", shortevent_descriptor.event_name_length);
    printf("shortevent_descriptor.event_name_char = 0x");
    for (i = 0; i < shortevent_descriptor.event_name_length; i++)
    {
        printf("%02x ", shortevent_descriptor.event_name_char[i]);
    }
    printf("\n");

}

void fprintf_EIT_head(EIT_packet_header EITpacket_header, FILE *fp)
{
    fprintf(fp, "EITpacket_header->table_id              = 0x%02x  (printf_EIT_head) \n", EITpacket_header.table_id);
    fprintf(fp, "EITpacket_header->section_number        = 0x%02x  (printf_EIT_head) \n", EITpacket_header.section_number);
    fprintf(fp, "EITpacket_header->last_secton_number    = 0x%02x  (printf_EIT_head) \n", EITpacket_header.last_secton_number);
    fprintf(fp, "EITpacket_header->service_id            = 0x%02x  (printf_EIT_head) \n", EITpacket_header.service_id);

    fprintf(fp, "\n");
}

void printf_EIT_head(EIT_packet_header EITpacket_header)
{
    printf("EITpacket_header->table_id              = 0x%02x  (printf_EIT_head) \n", EITpacket_header.table_id);
    printf("EITpacket_header->section_number        = 0x%02x  (printf_EIT_head) \n", EITpacket_header.section_number);
    printf("EITpacket_header->last_secton_number    = 0x%02x  (printf_EIT_head) \n", EITpacket_header.last_secton_number);
    printf("EITpacket_header->service_id            = 0x%02x  (printf_EIT_head) \n", EITpacket_header.service_id);

    printf("\n");
}


//指针偏移函数，将ts_data经过 pointer_field 偏移后的数据重新赋值给柔性数组：
void shift_TS_EIT_data(EIT_Package_data* (*EIT_Package_data_path), unsigned int payload_unit_start_indicator)
{
    int newsize = 0;

    switch (payload_unit_start_indicator)
    {
        case 1:
        {
            int pointer_field = (*EIT_Package_data_path)->EIT_Package_data[4];

            newsize = ((*EIT_Package_data_path)->package_data_length - (pointer_field + 1 + 4));

            EIT_Package_data* new_EIT_Data = malloc(sizeof (EIT_Package_data) + newsize * sizeof (unsigned char));
            if (new_EIT_Data == NULL)
            {
                return;
            }

            memcpy(new_EIT_Data->EIT_Package_data, ((*EIT_Package_data_path)->EIT_Package_data + (pointer_field + 1 + 4)), newsize);  //复制内存时，应该从偏移后的位置开始复制
            new_EIT_Data->package_data_length = newsize;  //更新数据长度
            free(*EIT_Package_data_path);      //释放最开始的指针

            *EIT_Package_data_path = new_EIT_Data;      //数据指针重定向

            break;
        }

        case 0:
        {
            int pointer_field = 0;

            newsize = ((*EIT_Package_data_path)->package_data_length - (pointer_field + 0 + 4));
            EIT_Package_data* new_EIT_Data = malloc(sizeof (EIT_Package_data) + newsize * sizeof (unsigned char));
            if (new_EIT_Data == NULL)
            {
                return;
            }

            memcpy(new_EIT_Data->EIT_Package_data, ((*EIT_Package_data_path)->EIT_Package_data + (pointer_field + 0 + 4)), newsize);
            new_EIT_Data->package_data_length = newsize;  //更新数据长度
            free(*EIT_Package_data_path);      //释放最开始的指针

            *EIT_Package_data_path = new_EIT_Data;      //数据指针重定向

            break;
        }
    }
}

