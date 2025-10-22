#include "TS_CAT.h"

int cat_version_number = 0;
int first_import_cat_version_number = 1;

unsigned char* descriptor_data = NULL;
CAT_packet_header CATpacket_header = {0};


int  TS_CAT_Analyse(unsigned char *packetbuffer, int package_length)
{
    //printf("find CAT package;\n");

    TS_packet_header TSpackethead = {0};
    Import_package_head(&TSpackethead, packetbuffer,0);

    if(0x0001 != TSpackethead.PID)
        return 0;
    if(package_length > 204)
        return 0;

    CAT_Data* CAT_Data_Path = malloc(sizeof (CAT_Data) + package_length * sizeof (unsigned char));

    memcpy(CAT_Data_Path->CAT_Data, packetbuffer, package_length);
    CAT_Data_Path->section_all_length = package_length;
    shift_TS_CAT_data(&CAT_Data_Path, TSpackethead.payload_unit_start_indicator);



    Import_CAT_head(CAT_Data_Path->CAT_Data, &CATpacket_header, 0);

    switch (first_import_cat_version_number)
    {
        case 1:
        {
            cat_version_number = CATpacket_header.version_number;
            first_import_cat_version_number = 0;
            break;
        }
        case 0:
        {
            if(cat_version_number == CATpacket_header.version_number)
            {
                return 1;   //版本号没发生改变，不需要重新更新CAT
            }
            else
            {
                printf("cat_version_number is change    (TS_CAT_Analyse) \n");
                break;
            }
        }
    }


    if(1 == TSpackethead.payload_unit_start_indicator)
    {
        //首包处理
        if(0x01 != CATpacket_header.table_id)
        {
            printf("table_id error, not is CAT.table_id  (TS_CAT_Analyse) \n");
            return 0;
        }

        //二： 判断 current_next_indicatior 这个表是否可用
        if(0 == CATpacket_header.current_next_indicator)
        {
            printf("CAT_Data is N/A     (TS_CAT_Analyse) \n");
            return 0;
        }

        //仍未加入 section_length 长度判断，默认一个TS包 包括了所有的 section 等待增加
        truncature_package_get_section3(&CAT_Data_Path, CATpacket_header.section_length);

        //解析CAT表数据：
        analysis_CAT_descriptor(CAT_Data_Path);

    }

    free(CAT_Data_Path);
    return 1;
}


void analysis_CAT_descriptor(CAT_Data* CAT_Data_Path)
{
    printf("\nCAT data length is %d    (analysis_CAT_descriptor) \n", CAT_Data_Path->section_all_length);

    FILE* fp;
    int err = fopen_s(&fp, "CAT.txt", "w");
    if (err != 0) 
    {
        printf("Error opening file: %d\n", err);
        return;
    }
    if(NULL == fp)
    {
        printf("CAT FILE not output");
        return;
    }

    printf_CAT_Data(CATpacket_header, fp);

    cJSON* CAT = cJSON_CreateObject();
    cJSON_AddItemToObject(ts_json, "CAT", CAT);

    cJSON* CAT_Section_0 = cJSON_CreateObject();
    cJSON_AddItemToObject(CAT, "section 0", CAT_Section_0);

    cJSON* CAT_header = cJSON_CreateObject();
    cJSON_AddItemToObject(CAT_Section_0, "CAT_header", CAT_header);

    cJSON_AddStringToObject(CAT_header, "table_name", "CAT");
    cJSON_AddNumberToObject(CAT_header, "table_id", CATpacket_header.table_id);
    cJSON_AddNumberToObject(CAT_header, "section_systax_indicator", CATpacket_header.section_systax_indicator);
    cJSON_AddNumberToObject(CAT_header, "section_length", CATpacket_header.section_length);
    cJSON_AddNumberToObject(CAT_header, "version_number", CATpacket_header.version_number);
    cJSON_AddNumberToObject(CAT_header, "current_next_indicator", CATpacket_header.current_next_indicator);
    cJSON_AddNumberToObject(CAT_header, "section_number", CATpacket_header.section_number);
    cJSON_AddNumberToObject(CAT_header, "last_secton_number", CATpacket_header.last_secton_number);

    cJSON* CAT_descriptor = cJSON_CreateArray();    //创建描述子节点
    cJSON_AddItemToObject(CAT_Section_0, "descriptor", CAT_descriptor); //将描述子节点加入 section

    descriptor_data = malloc(sizeof (unsigned char) * (CAT_Data_Path->section_all_length - 4));
    if (descriptor_data == NULL)
    {
        return;
    }
    memcpy(descriptor_data, CAT_Data_Path->CAT_Data, (CAT_Data_Path->section_all_length - 4));

    printf("\nCAT descriptor_data is %d    (analysis_CAT_descriptor) \n", CAT_Data_Path->section_all_length);
    fprintf(fp, "\nCAT descriptor_data is %d    (analysis_CAT_descriptor) \n", CAT_Data_Path->section_all_length);
    for(i = 0; i < CAT_Data_Path->section_all_length - 4; i++)
    {
        printf("0x%02x ", descriptor_data[i]);
        fprintf(fp, "0x%02x ", descriptor_data[i]);
    }
    printf("\n");
    fprintf(fp, "\n");

    //输出CRC
    printf("crc = 0x");
    fprintf(fp, "crc = 0x");

    for(i = CAT_Data_Path->section_all_length - 4; i < CAT_Data_Path->section_all_length; i++)
    {
        printf("%02x", CAT_Data_Path->CAT_Data[i]);
        fprintf(fp, "%02x", CAT_Data_Path->CAT_Data[i]);
    }

    printf("\n");
    fprintf(fp, "\n\n");

    ts_json_str = cJSON_Print(ts_json);
    printf("add_CAT_JSON :\n %s \n", ts_json_str);

    fclose(fp);

    free(descriptor_data);
}


void truncature_package_get_section3(CAT_Data* (*CAT_Data_Path), int section_length)
{
    int size = section_length - 5;      //for循环在 section_length 后5个字节后
    CAT_Data* new_Data_Path = malloc(sizeof (CAT_Data) + size * sizeof (unsigned char));
    if (new_Data_Path == NULL)
    {
        return;
    }
    memcpy(new_Data_Path->CAT_Data, (*CAT_Data_Path)->CAT_Data + 8, size); //指针往后 8
    new_Data_Path->section_all_length = size;

    free(*CAT_Data_Path);

    *CAT_Data_Path = new_Data_Path;
}


void Import_CAT_head(unsigned char *CAT_Data, CAT_packet_header* CATpacket_header, int i)
{
    CATpacket_header->table_id                      =   CAT_Data[0];
    CATpacket_header->section_systax_indicator      =   CAT_Data[1] >> 7;
    CATpacket_header->section_length                = ((CAT_Data[1] & 0x0f) << 8) | CAT_Data[2];
    CATpacket_header->version_number                = ( CAT_Data[5] >> 1) & 0x1f;
    CATpacket_header->current_next_indicator        =   CAT_Data[5] >> 7;
    CATpacket_header->section_number                =   CAT_Data[6];
    CATpacket_header->last_secton_number            =   CAT_Data[7];

    if(1 == i)
    {
        //printf_CAT_Data(*CATpacket_header);
    }
}


void printf_CAT_Data(CAT_packet_header CATpacket_header, FILE *fp)
{
    printf("CATpacket_header->table_id                  = 0x%02x  (printf_CAT_Data) \n", CATpacket_header.table_id);
    printf("CATpacket_header->section_systax_indicator  = 0x%02x  (printf_CAT_Data) \n", CATpacket_header.section_systax_indicator);
    printf("CATpacket_header->section_length            = 0x%02x  (printf_CAT_Data) \n", CATpacket_header.section_length);
    printf("CATpacket_header->version_number            = 0x%02x  (printf_CAT_Data) \n", CATpacket_header.version_number);
    printf("CATpacket_header->current_next_indicator    = 0x%02x  (printf_CAT_Data) \n", CATpacket_header.current_next_indicator);
    printf("CATpacket_header->section_number            = 0x%02x  (printf_CAT_Data) \n", CATpacket_header.section_number);
    printf("CATpacket_header->last_secton_number        = 0x%02x  (printf_CAT_Data) \n", CATpacket_header.last_secton_number);
    printf("\n");

    fprintf(fp, "CATpacket_header->table_id                  = 0x%02x  (printf_CAT_Data) \n", CATpacket_header.table_id);
    fprintf(fp, "CATpacket_header->section_systax_indicator  = 0x%02x  (printf_CAT_Data) \n", CATpacket_header.section_systax_indicator);
    fprintf(fp, "CATpacket_header->section_length            = 0x%02x  (printf_CAT_Data) \n", CATpacket_header.section_length);
    fprintf(fp, "CATpacket_header->version_number            = 0x%02x  (printf_CAT_Data) \n", CATpacket_header.version_number);
    fprintf(fp, "CATpacket_header->current_next_indicator    = 0x%02x  (printf_CAT_Data) \n", CATpacket_header.current_next_indicator);
    fprintf(fp, "CATpacket_header->section_number            = 0x%02x  (printf_CAT_Data) \n", CATpacket_header.section_number);
    fprintf(fp, "CATpacket_header->last_secton_number        = 0x%02x  (printf_CAT_Data) \n", CATpacket_header.last_secton_number);
    fprintf(fp, "\n");
}


//指针偏移函数，将ts_data经过 pointer_field 偏移后的数据重新赋值给柔性数组：
void shift_TS_CAT_data(CAT_Data* (*CAT_Data_Path), unsigned int payload_unit_start_indicator)
{
    int newsize = 0;

    switch (payload_unit_start_indicator)
    {
        case 1:
        {

            int pointer_field = (*CAT_Data_Path)->CAT_Data[4];

            newsize = ((*CAT_Data_Path)->section_all_length - (pointer_field + 1 + 4));
            //printf("\n shift_newsize = %d     (shift_TS_CAT_data) \n", newsize);

            CAT_Data* new_CAT_Data = malloc(sizeof (CAT_Data) + newsize * sizeof (unsigned char));
            if (new_CAT_Data == NULL)
            {
                return;
            }
            memcpy(new_CAT_Data->CAT_Data, ((*CAT_Data_Path)->CAT_Data + (pointer_field + 1 + 4)), newsize);  //复制内存时，应该从偏移后的位置开始复制
            new_CAT_Data->section_all_length = newsize;  //更新数据长度
            free(*CAT_Data_Path);      //释放最开始的指针

            *CAT_Data_Path = new_CAT_Data;      //数据指针重定向

            break;
        }

        case 0:
        {
            int pointer_field = 0;

            newsize = ((*CAT_Data_Path)->section_all_length - (pointer_field + 0 + 4));
            CAT_Data* new_CAT_Data = malloc(sizeof (CAT_Data) + newsize * sizeof (unsigned char));
            if (new_CAT_Data == NULL)
            {
                return;
            }

            memcpy(new_CAT_Data->CAT_Data, ((*CAT_Data_Path)->CAT_Data + (pointer_field + 0 + 4)), newsize);
            new_CAT_Data->section_all_length = newsize;  //更新数据长度
            free(*CAT_Data_Path);      //释放最开始的指针

            *CAT_Data_Path = new_CAT_Data;      //数据指针重定向

            break;
        }
    }
}
