#include "TS_TDT.h"

//TOT的描述子
unsigned char* TOT_descriptor_data = NULL;
int TOT_Collect_signals = 0;
int TDT_Collect_signals = 0;    //开局判断是否收齐，若收齐则不在收包


int TS_TDT_Analyse(unsigned char *packetbuffer, int package_length)
{
    if((1 == TOT_Collect_signals) && (1 == TDT_Collect_signals))
        return 1;

    TS_packet_header TSpackethead = {0};

    Import_package_head(&TSpackethead, packetbuffer,0);

    if(0x0014 != TSpackethead.PID)
        return 0;
    if(package_length > 204)
        return 0;

    TDT_Data* TDT_Data_Path = malloc(sizeof (TDT_Data) + package_length * sizeof (unsigned char));

    memcpy(TDT_Data_Path->TDT_Data, packetbuffer, package_length);
    TDT_Data_Path->section_all_length = package_length;
    shift_TS_TDT_data(&TDT_Data_Path, TSpackethead.payload_unit_start_indicator);

    unsigned int table_id = TDT_Data_Path->TDT_Data[0]; //先导出PID
    //判断是 TDT 还是 TOT
    if((0x70 == table_id) && 0 == TDT_Collect_signals)    //0x70表示为TDT
    {
        if(1 == TDT_Collect_signals)
            return 0;
        TDT_packet_header TDTpacket_header = {0};
        Import_TDT_head(TDT_Data_Path->TDT_Data, &TDTpacket_header, 1);
        free(TDT_Data_Path);
        TDT_Collect_signals = 1;
    }
    else if((0x73 == table_id) && (0 == TOT_Collect_signals))   //0x73表示为TOT
    {
        if(1 == TOT_Collect_signals)
            return 0;
        TOT_packet_header TOTpacket_header = {0};
        Local_time_offset_descriptor Localtime_offset_descriptor = { 0 };

        //printf("find TOT package; \n");
        Import_TOT_head(TDT_Data_Path->TDT_Data, &TOTpacket_header, &Localtime_offset_descriptor, 1);
        free(TDT_Data_Path);
        TOT_Collect_signals = 1;
    }
    return 1;
}


void Import_TOT_head(unsigned char *TOT_Data, TOT_packet_header* TOTpacket_header, Local_time_offset_descriptor* Localtime_offset_descriptor, int j)
{
    TOTpacket_header->table_id                      =   TOT_Data[0];
    TOTpacket_header->section_systax_indicator      =   TOT_Data[1] >> 7;
    TOTpacket_header->reserved_future_use           =   TOT_Data[1] >> 6 & 0X1;
    TOTpacket_header->reserved1                     =   TOT_Data[1] >> 4 & 0x03;
    TOTpacket_header->secton_length                 = ((TOT_Data[1] &  0x0f) << 8) | TOT_Data[2];

    cJSON* TOT = cJSON_CreateObject();
    cJSON_AddItemToObject(ts_json, "TOT", TOT);

    cJSON* TOT_Section_0 = cJSON_CreateObject();
    cJSON_AddItemToObject(TOT, "section 0", TOT_Section_0);

    cJSON* TOT_header = cJSON_CreateObject();
    cJSON_AddItemToObject(TOT_Section_0, "TOT_header", TOT_header);

    cJSON_AddStringToObject(TOT_header, "table_name", "TOT");
    cJSON_AddNumberToObject(TOT_header, "table_id", TOTpacket_header->table_id);
    cJSON_AddNumberToObject(TOT_header, "section_systax_indicator", TOTpacket_header->section_systax_indicator);
    cJSON_AddNumberToObject(TOT_header, "reserved_future_use", TOTpacket_header->reserved_future_use);
    cJSON_AddNumberToObject(TOT_header, "reserved", TOTpacket_header->reserved1);
    cJSON_AddNumberToObject(TOT_header, "secton_length", TOTpacket_header->secton_length);

    cJSON* MJD_Data = cJSON_CreateArray();  //创建一个 MJD_Data 节点
    cJSON_AddItemToObject(TOT_Section_0, "MJD_Data", MJD_Data); //将 MJD_Data 加入到 TDT_Section_0 中
    for(i = 0; i < 2; i++)
    {
        TOTpacket_header->MJD_Data[i] = TOT_Data[3 + i];
        cJSON* mjd_data = cJSON_CreateNumber(TOT_Data[3 + i]);
        cJSON_AddItemToArray(MJD_Data, mjd_data);
    }

    cJSON* UTC_Time = cJSON_CreateArray();  //创建一个 section_data 节点
    cJSON_AddItemToObject(TOT_Section_0, "UTC_Time", UTC_Time); //将 section_data 加入到 PAT_Section_0 中
    for(i = 0; i < 3; i++)
    {
        TOTpacket_header->UTC_Time[i] = TOT_Data[5 + i];
        cJSON* utc_time = cJSON_CreateNumber(TOT_Data[5 + i]);
        cJSON_AddItemToArray(UTC_Time, utc_time);
    }

    TOTpacket_header->reserved2                     =   TOT_Data[8] >> 4;
    TOTpacket_header->descriptors_loop_length       =  ((TOT_Data[8] & 0x0f) << 8) | TOT_Data[9];

    TOT_descriptor_data = malloc((TOTpacket_header->descriptors_loop_length + 4) * sizeof (unsigned char));
    if (TOT_descriptor_data == NULL)
    {
        return;
    }
    memcpy(TOT_descriptor_data, &TOT_Data[10], TOTpacket_header->descriptors_loop_length + 4);

    Localtime_offset_descriptor->descriptor_tag = TOT_descriptor_data[0];
    Localtime_offset_descriptor->descriptor_length = TOT_descriptor_data[1];
    Localtime_offset_descriptor->country_code = ((TOT_descriptor_data[2] << 16) | (TOT_descriptor_data[3] << 8)) | TOT_descriptor_data[4];
    Localtime_offset_descriptor->county_region_id = (TOT_descriptor_data[5] & 0xfc) >> 2;
    Localtime_offset_descriptor->local_time_offset_polarity = TOT_descriptor_data[5] & 0x01;
    Localtime_offset_descriptor->local_time_offset = (TOT_descriptor_data[6] << 8) | TOT_descriptor_data[7];
    Localtime_offset_descriptor->next_time_offset = (TOT_descriptor_data[13] << 8) | TOT_descriptor_data[14];

    if(1 == j)
    {
        printf_TOT_Data(*TOTpacket_header, *Localtime_offset_descriptor);
    }

    FILE* fp;
    int err = fopen_s(&fp, "TOT.txt", "w");
    if (err != 0) {
        printf("Error opening file: %d\n", err);
        return;
    }
    if(NULL == fp)
    {
        printf("TOT FILE not output");
        return;
    }
    fprintf_TOT_Data(*TOTpacket_header, *Localtime_offset_descriptor, fp);

    printf("TOT_descriptors = 0x");
    fprintf(fp, "TOT_descriptors = 0x");

    cJSON* TOT_descriptor = cJSON_CreateArray();    //创建描述子节点
    cJSON_AddItemToObject(TOT_Section_0, "descriptor", TOT_descriptor); //将描述子节点加入 section

    for(k = 0; k < TOTpacket_header->descriptors_loop_length; k++)
    {
        printf("%02x ", TOT_descriptor_data[k]);
        fprintf(fp, "%02x ", TOT_descriptor_data[k]);
        cJSON* descriptor_data = cJSON_CreateNumber(TOT_descriptor_data[k]);
        cJSON_AddItemToArray(TOT_descriptor, descriptor_data);
    }
    printf("\nTOT_CRC = 0x");
    printf("%02x%02x%02x%02x \n\n",TOT_descriptor_data[k], TOT_descriptor_data[k + 1], TOT_descriptor_data[k + 2], TOT_descriptor_data[k + 3]);
    fprintf(fp, "\nTOT_CRC = 0x");
    fprintf(fp, "%02x%02x%02x%02x \n\n",TOT_descriptor_data[k], TOT_descriptor_data[k + 1], TOT_descriptor_data[k + 2], TOT_descriptor_data[k + 3]);

    cJSON* CRC = cJSON_CreateArray();  //创建一个 section_data 节点
    cJSON_AddItemToObject(TOT_Section_0, "CRC", CRC); //将 section_data 加入到 PAT_Section_0 中
    cJSON* CRC_data = cJSON_CreateNumber(TOT_descriptor_data[k]);
    cJSON_AddItemToArray(CRC, CRC_data);
    CRC_data = cJSON_CreateNumber(TOT_descriptor_data[k+1]);
    cJSON_AddItemToArray(CRC, CRC_data);
    CRC_data = cJSON_CreateNumber(TOT_descriptor_data[k+2]);
    cJSON_AddItemToArray(CRC, CRC_data);
    CRC_data = cJSON_CreateNumber(TOT_descriptor_data[k+3]);
    cJSON_AddItemToArray(CRC, CRC_data);





    ts_json_str = cJSON_Print(ts_json);
    printf("add_TOT_JSON :\n %s \n", ts_json_str);

    fclose(fp);
}

void fprintf_TOT_Data(TOT_packet_header TOTpacket_header, Local_time_offset_descriptor Localtime_offset_descriptor, FILE *fp)
{
    fprintf(fp, "TOTpacket_header.table_id                   = 0x%02x        (printf_TOT_Data) \n", TOTpacket_header.table_id);
    fprintf(fp, "TOTpacket_header.section_systax_indicator   = 0x%02x        (printf_TOT_Data) \n", TOTpacket_header.section_systax_indicator);
    fprintf(fp, "TOTpacket_header.reserved_future_use        = 0x%02x        (printf_TOT_Data) \n", TOTpacket_header.reserved_future_use);
    fprintf(fp, "TOTpacket_header.reserved                   = 0x%02x        (printf_TOT_Data) \n", TOTpacket_header.reserved1);
    fprintf(fp, "TOTpacket_header.secton_length              = 0x%02x(%d)    (printf_TOT_Data) \n", TOTpacket_header.secton_length, TOTpacket_header.secton_length);
    fprintf(fp, "TOTpacket_header.descriptors_loop_length    = 0x%02x(%d)    (printf_TOT_Data) \n", TOTpacket_header.descriptors_loop_length, TOTpacket_header.descriptors_loop_length);

    fprintf(fp, "TDTpacket_header.MJD_Data[i] = 0x");
    for(i = 0; i < 2; i++)
    {
        fprintf(fp, "%02x",TOTpacket_header.MJD_Data[i]);

    }
    fprintf(fp, "\nTDTpacket_header.UTC_Time[i] = 0x");
    for(i = 0; i < 3; i++)
    {
        fprintf(fp, "%02x",TOTpacket_header.UTC_Time[i]);
    }

    fprintf(fp, "\n\nLocal time offset descriptor.descriptor_tag = 0x%02x \n", Localtime_offset_descriptor.descriptor_tag);
    fprintf(fp, "Local time offset descriptor.descriptor_length = 0x%x \n", Localtime_offset_descriptor.descriptor_length);
    fprintf(fp, "Local time offset descriptor.country_code = 0x%02x \n", Localtime_offset_descriptor.country_code);
    fprintf(fp, "Local time offset descriptor.county_region_id = 0x%x \n", Localtime_offset_descriptor.county_region_id);
    fprintf(fp, "Local time offset descriptor.local_time_offset_polarity = 0x%x \n", Localtime_offset_descriptor.local_time_offset_polarity);
    fprintf(fp, "Local time offset descriptor.local_time_offset = 0x%02x \n", Localtime_offset_descriptor.local_time_offset);
    fprintf(fp, "Local time offset descriptor.next_time_offset = 0x%02x \n", Localtime_offset_descriptor.next_time_offset);
    fprintf(fp, "\n");
}

void printf_TOT_Data(TOT_packet_header TOTpacket_header, Local_time_offset_descriptor Localtime_offset_descriptor)
{
    printf("TOTpacket_header.table_id                   = 0x%02x        (printf_TOT_Data) \n", TOTpacket_header.table_id);
    printf("TOTpacket_header.section_systax_indicator   = 0x%02x        (printf_TOT_Data) \n", TOTpacket_header.section_systax_indicator);
    printf("TOTpacket_header.reserved_future_use        = 0x%02x        (printf_TOT_Data) \n", TOTpacket_header.reserved_future_use);
    printf("TOTpacket_header.reserved                   = 0x%02x        (printf_TOT_Data) \n", TOTpacket_header.reserved1);
    printf("TOTpacket_header.secton_length              = 0x%02x(%d)    (printf_TOT_Data) \n", TOTpacket_header.secton_length, TOTpacket_header.secton_length);
    printf("TOTpacket_header.descriptors_loop_length    = 0x%02x(%d)    (printf_TOT_Data) \n", TOTpacket_header.descriptors_loop_length, TOTpacket_header.descriptors_loop_length);

    printf("TDTpacket_header.MJD_Data[i] = 0x");
    for(i = 0; i < 2; i++)
    {
        printf("%02x",TOTpacket_header.MJD_Data[i]);

    }
    printf("\nTDTpacket_header.UTC_Time[i] = 0x");
    for(i = 0; i < 3; i++)
    {
        printf("%02x",TOTpacket_header.UTC_Time[i]);
    }
    printf("\n");

    printf("\nLocal time offset descriptor.descriptor_tag = 0x%02x \n", Localtime_offset_descriptor.descriptor_tag);
    printf("Local time offset descriptor.descriptor_length = 0x%x \n", Localtime_offset_descriptor.descriptor_length);
    printf("Local time offset descriptor.country_code = 0x%02x \n", Localtime_offset_descriptor.country_code);
    printf("Local time offset descriptor.county_region_id = 0x%x \n", Localtime_offset_descriptor.county_region_id);
    printf("Local time offset descriptor.local_time_offset_polarity = 0x%x \n", Localtime_offset_descriptor.local_time_offset_polarity);
    printf("Local time offset descriptor.local_time_offset = 0x%02x \n", Localtime_offset_descriptor.local_time_offset);
    printf("Local time offset descriptor.next_time_offset = 0x%02x \n", Localtime_offset_descriptor.next_time_offset);
}


void Import_TDT_head(unsigned char *TDT_Data, TDT_packet_header* TDTpacket_header, int j)
{
    TDTpacket_header->table_id                      =   TDT_Data[0];
    TDTpacket_header->section_systax_indicator      =   TDT_Data[1] >> 7;
    TDTpacket_header->reserved_future_use           =   TDT_Data[1] >> 6 & 0X1;
    TDTpacket_header->reserved                      =   TDT_Data[1] >> 4 & 0x03;
    TDTpacket_header->secton_length                 = ((TDT_Data[1] &  0x0f) << 8) | TDT_Data[2];

    cJSON* TDT = cJSON_CreateObject();
    cJSON_AddItemToObject(ts_json, "TDT", TDT);

    cJSON* TDT_Section_0 = cJSON_CreateObject();
    cJSON_AddItemToObject(TDT, "section 0", TDT_Section_0);

    cJSON* TDT_header = cJSON_CreateObject();
    cJSON_AddItemToObject(TDT_Section_0, "TDT_header", TDT_header);

    cJSON_AddStringToObject(TDT_header, "table_name", "TDT");
    cJSON_AddNumberToObject(TDT_header, "table_id", TDTpacket_header->table_id);
    cJSON_AddNumberToObject(TDT_header, "section_systax_indicator", TDTpacket_header->section_systax_indicator);
    cJSON_AddNumberToObject(TDT_header, "reserved_future_use", TDTpacket_header->reserved_future_use);
    cJSON_AddNumberToObject(TDT_header, "reserved", TDTpacket_header->reserved);
    cJSON_AddNumberToObject(TDT_header, "secton_length", TDTpacket_header->secton_length);


    cJSON* MJD_Data = cJSON_CreateArray();  //创建一个 MJD_Data 节点
    cJSON_AddItemToObject(TDT_Section_0, "MJD_Data", MJD_Data); //将 MJD_Data 加入到 TDT_Section_0 中
    for(i = 0; i < 2; i++)
    {
        TDTpacket_header->MJD_Data[i] = TDT_Data[3 + i];
        cJSON* mjd_data = cJSON_CreateNumber(TDT_Data[3 + i]);
        cJSON_AddItemToArray(MJD_Data, mjd_data);
    }

    cJSON* UTC_Time = cJSON_CreateArray();  //创建一个 section_data 节点
    cJSON_AddItemToObject(TDT_Section_0, "UTC_Time", UTC_Time); //将 section_data 加入到 PAT_Section_0 中
    for(i = 0; i < 3; i++)
    {
        TDTpacket_header->UTC_Time[i] = TDT_Data[5 + i];
        cJSON* utc_time = cJSON_CreateNumber(TDT_Data[5 + i]);
        cJSON_AddItemToArray(UTC_Time, utc_time);
    }

    if(1 == j)
    {
        printf_TDT_Data(*TDTpacket_header);
    }

    FILE* fp;
    int err = fopen_s(&fp, "TDT.txt", "w");
    if (err != 0) {
        printf("Error opening file: %d\n", err);
        return;
    }
    if(NULL == fp)
    {
        printf("TDT FILE not output");
        return;
    }

    ts_json_str = cJSON_Print(ts_json);
    printf("add_TDT_JSON :\n %s \n", ts_json_str);

    fprintf_TDT_Data(*TDTpacket_header, fp);
    fclose(fp);
}

void fprintf_TDT_Data(TDT_packet_header TDTpacket_header, FILE *fp)
{
    fprintf(fp, "TDTpacket_header.table_id                   = 0x%02x    (printf_TDT_Data) \n", TDTpacket_header.table_id);
    fprintf(fp, "TDTpacket_header.section_systax_indicator   = 0x%02x    (printf_TDT_Data) \n", TDTpacket_header.section_systax_indicator);
    fprintf(fp, "TDTpacket_header.reserved_future_use        = 0x%02x    (printf_TDT_Data) \n", TDTpacket_header.reserved_future_use);
    fprintf(fp, "TDTpacket_header.reserved                   = 0x%02x    (printf_TDT_Data) \n", TDTpacket_header.reserved);
    fprintf(fp, "TDTpacket_header.secton_length              = 0x%02x    (printf_TDT_Data) \n", TDTpacket_header.secton_length);
    fprintf(fp, "TDTpacket_header.MJD_Data[i] = 0x");
    for(i = 0; i < 2; i++)
    {
        fprintf(fp, "%02x",TDTpacket_header.MJD_Data[i]);

    }
    fprintf(fp, "\nTDTpacket_header.UTC_Time[i] = 0x");
    for(i = 0; i < 3; i++)
    {
        fprintf(fp, "%02x",TDTpacket_header.UTC_Time[i]);
    }
    fprintf(fp, "\n\n");
}

void printf_TDT_Data(TDT_packet_header TDTpacket_header)
{
    printf("TDTpacket_header.table_id                   = 0x%02x    (printf_TDT_Data) \n", TDTpacket_header.table_id);
    printf("TDTpacket_header.section_systax_indicator   = 0x%02x    (printf_TDT_Data) \n", TDTpacket_header.section_systax_indicator);
    printf("TDTpacket_header.reserved_future_use        = 0x%02x    (printf_TDT_Data) \n", TDTpacket_header.reserved_future_use);
    printf("TDTpacket_header.reserved                   = 0x%02x    (printf_TDT_Data) \n", TDTpacket_header.reserved);
    printf("TDTpacket_header.secton_length              = 0x%02x    (printf_TDT_Data) \n", TDTpacket_header.secton_length);
    printf("TDTpacket_header.MJD_Data[i] = 0x");
    for(i = 0; i < 2; i++)
    {
        printf("%02x",TDTpacket_header.MJD_Data[i]);

    }
    printf("\nTDTpacket_header.UTC_Time[i] = 0x");
    for(i = 0; i < 3; i++)
    {
        printf("%02x",TDTpacket_header.UTC_Time[i]);
    }
    printf("\n\n");
}



//指针偏移函数，将ts_data经过 pointer_field 偏移后的数据重新赋值给柔性数组：
void shift_TS_TDT_data(TDT_Data* (*TDT_Data_Path), unsigned int payload_unit_start_indicator)
{
    int newsize = 0;

    switch (payload_unit_start_indicator)
    {
        case 1:
        {

            int pointer_field = (*TDT_Data_Path)->TDT_Data[4];

            newsize = ((*TDT_Data_Path)->section_all_length - (pointer_field + 1 + 4));
            //printf("\n shift_newsize = %d     (shift_TS_CAT_data) \n", newsize);

            TDT_Data* new_TDT_Data = malloc(sizeof (TDT_Data) + newsize * sizeof (unsigned char));
            if (new_TDT_Data == NULL)
            {
                return;
            }

            memcpy(new_TDT_Data->TDT_Data, ((*TDT_Data_Path)->TDT_Data + (pointer_field + 1 + 4)), newsize);  //复制内存时，应该从偏移后的位置开始复制
            new_TDT_Data->section_all_length = newsize;  //更新数据长度
            free(*TDT_Data_Path);      //释放最开始的指针

            *TDT_Data_Path = new_TDT_Data;      //数据指针重定向

            break;
        }

        case 0:
        {
            int pointer_field = 0;

            newsize = ((*TDT_Data_Path)->section_all_length - (pointer_field + 0 + 4));
            TDT_Data* new_TDT_Data = malloc(sizeof (TDT_Data) + newsize * sizeof (unsigned char));
            if (new_TDT_Data == NULL)
            {
                return;
            }

            memcpy(new_TDT_Data->TDT_Data, ((*TDT_Data_Path)->TDT_Data + (pointer_field + 0 + 4)), newsize);
            new_TDT_Data->section_all_length = newsize;  //更新数据长度
            free(*TDT_Data_Path);      //释放最开始的指针

            *TDT_Data_Path = new_TDT_Data;      //数据指针重定向

            break;
        }
    }
}

