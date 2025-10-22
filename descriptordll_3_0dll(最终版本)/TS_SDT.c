#include "TS_SDT.h"

untreated_data *untreated_data_Path = NULL;

SDT_Section_Data *SDT_Section_Data_Path = NULL;
SDT_all_Data SDT_all_Data_Path = {0};
BAT_section_Data *BAT_section_Data_Path = NULL;
BAT_all_Data BAT_all_Data_Path = {0};

int SDT_json_sign = 1;
cJSON* SDT = NULL;  //
cJSON* SDT_Section[4] = {NULL};  //
int SDT_json_section_num = 0;


int BAT_json_sign = 1;
cJSON* BAT = NULL;  //
cJSON* BAT_Section = NULL;  //


//首段首包判断标志位
int SDT_actual_version_number = 0;
int first_import_SDT_actual_version_number = 1;
int SDT_other_version_number = 0;
int first_import_SDT_other_version_number  = 1;
int BAT_version_number = 0;
int first_import_BAT_version_number = 1;


//开始收表判断
int cellect_what;
/*
cellect_SDT_actual_strat    0
cellect_SDT_other_strat     1
cellect_BAT_strat           2
*/

int SDT_section_all_collected_signs = 0;
int BAT_section_all_collected_signs = 0;

SDT_packet_header SDTpacket_header;
BAT_packet_header BATpacket_header;

int TS_SDT_Analyse(unsigned char *packetbuffer, int package_length)
{
    TS_packet_header TSpackethead = {0};
    Import_package_head(&TSpackethead, packetbuffer,0);

    if(0x0011 != TSpackethead.PID)
        return 0;
    if(package_length > 204)
        return 0;

    untreated_data_Path = malloc(sizeof (untreated_data) + package_length * sizeof (unsigned char));
    memcpy(untreated_data_Path->untreated_data, packetbuffer, package_length);
    untreated_data_Path->package_data_length = package_length;
    shift_TS_SDT_data(&untreated_data_Path, TSpackethead.payload_unit_start_indicator);

    //判断是否为首包
    if(1 == TSpackethead.payload_unit_start_indicator)
    {
        //是首包写入结构体判断table_id
        unsigned int table_id = untreated_data_Path->untreated_data[0];
        //printf("table_id = 0x%02x           (TS_SDT_Analyse) \n", table_id);
        switch (table_id)   // 判断具体是哪个表
        {
            case 0x42:      // actual SDT
            {
                //printf("find actual SDT         (TS_SDT_Analyse) \n");
                cellect_what = 0;
                if (SDT_json_sign == 1)
                {
                    SDT = cJSON_CreateObject();  //
                    cJSON_AddItemToObject(ts_json, "SDT", SDT); //
                    SDT_json_sign = 0;
                }
                Analyse_actual_SDT(&untreated_data_Path, 1);    //具体分析三级函数，1 表示首包
                break;
            }
            case 0x46:      // not actual SDT
            {
                //printf("find not actual SDT     (TS_SDT_Analyse) \n");

                //cellect_what = 1;
                //Analyse_other_SDT(SDT_Data_Path->SDT_Data);     //具体分析三级函数，需求不用解析
                break;
            }
            case 0x4a:      // BAT
            {
                //printf("find BAT                (TS_SDT_Analyse) \n");
                cellect_what = 2;
                if (BAT_json_sign == 1)
                {
                    BAT = cJSON_CreateObject();  //
                    cJSON_AddItemToObject(ts_json, "BAT", BAT); //
                    BAT_json_sign = 0;
                }
                Analyse_BAT(&untreated_data_Path, 1); //具体分析三级函数, 1 表示首包
                       
                break;
            }
            default:        // 300468 标准中，还有ST表也是这个PID，同样根据table_id区分，此处不处理
            {
                //printf("find ST                 (TS_SDT_Analyse) \n");
                break;
            }
        }
    }
    else if (0 == TSpackethead.payload_unit_start_indicator)
    {
        switch (cellect_what)
        {
            case 0:
            {
                Analyse_actual_SDT(&untreated_data_Path, 0);    //具体分析三级函数，0 表示次包
                break;
            }
            case 1:
            {

                break;
            }
            case 2:
            {
                //Analyse_BAT(&untreated_data_Path, 0);
                break;
            }
        }
    }


    free(untreated_data_Path);
    return 1;
}

int Analyse_BAT(untreated_data **untreated_data_Path, int k)
{
    if(1 == k)
    {
        //为首包，写入结构体
        memset(&BATpacket_header, 0, sizeof (BAT_packet_header));   //清结构体
        //写入表头结构体
        Import_BAT_head((*untreated_data_Path)->untreated_data, &BATpacket_header, 0);

        switch (first_import_BAT_version_number)
        {
            case 1:
            {
                BAT_version_number = BATpacket_header.version_number;
                first_import_BAT_version_number = 0;
                BAT_Section = cJSON_CreateObject();  //
                cJSON_AddItemToObject(BAT, "section 0", BAT_Section);
                break;
            }
            case 0:
            {
                if(BAT_version_number == BATpacket_header.version_number)
                {
                    //判断 section 是否收齐
                    if (BAT_all_Data_Path.section_all_length == (BAT_all_Data_Path.section_number -1))
                    {
                        free(BAT_section_Data_Path);
                        BAT_section_Data_Path = NULL;
                        memset(&BATpacket_header, 0, sizeof (BAT_packet_header));
                        BAT_section_all_collected_signs = 1;
                        return 1;   //版本号没发生改变，不需要重新获取
                    }
                    else
                    {
                        break;
                    }
                }
                else
                {
                    printf("BAT_version_number is change    (Analyse_actual_BAT) \n");
                    break;
                }
            }
        }
        printf_BAT_head(&BATpacket_header);

        cJSON* BAT_header = cJSON_CreateObject();  
        cJSON_AddItemToObject(BAT_Section, "BAT_header", BAT_header); 

        cJSON_AddStringToObject(BAT_header, "table_name", "SDT");
        cJSON_AddNumberToObject(BAT_header, "table_id", BATpacket_header.table_id);
        cJSON_AddNumberToObject(BAT_header, "section_systax_indicator", BATpacket_header.section_systax_indicator);
        cJSON_AddNumberToObject(BAT_header, "section_length", BATpacket_header.section_length);
        cJSON_AddNumberToObject(BAT_header, "bouquet_id", BATpacket_header.bouquet_id);
        cJSON_AddNumberToObject(BAT_header, "version_number", BATpacket_header.version_number);
        cJSON_AddNumberToObject(BAT_header, "current_next_indicator", BATpacket_header.current_next_indicator);
        cJSON_AddNumberToObject(BAT_header, "section_number", BATpacket_header.section_number);
        cJSON_AddNumberToObject(BAT_header, "last_secton_number", BATpacket_header.last_secton_number);
        cJSON_AddNumberToObject(BAT_header, "bouquet_descriptors_length", BATpacket_header.bouquet_descriptors_length);

        BAT_section_Data_Path = malloc(sizeof (BAT_section_Data) + (BATpacket_header.section_length + 3)*sizeof (unsigned char));
        if (BAT_section_Data_Path == NULL)
        {
            return 0;
        }
        BAT_all_Data_Path.section_all_length = BATpacket_header.last_secton_number;

        switch (BATpacket_header.section_length > ((*untreated_data_Path)->package_data_length - 5)? 1:0)
        {
            case 0:
            {
                BAT_all_Data_Path.section_number++;
                memcpy((BAT_section_Data_Path)->BAT_Data, (*untreated_data_Path)->untreated_data, BATpacket_header.section_length + 3);
                (BAT_section_Data_Path)->section_length = BATpacket_header.section_length + 3;
                (BAT_section_Data_Path)->section_number = BATpacket_header.section_number;

                break;
            }
            case 1:
            {
                //将这个包所有的数据都存入 section_data[]
                memcpy((BAT_section_Data_Path)->BAT_Data, (*untreated_data_Path)->untreated_data, (*untreated_data_Path)->package_data_length);
                (BAT_section_Data_Path)->section_length = (*untreated_data_Path)->package_data_length;
                (BAT_section_Data_Path)->section_number = BATpacket_header.section_number;

                //因为还没收齐，所以下一个包是这个包的继续数据，直接到次包处理
                break;
            }
        }
    }
    else if(0 == k)     //次包判断
    {
        if(1 == BAT_section_all_collected_signs)
        {
            free((BAT_section_Data_Path));
            (BAT_section_Data_Path) = NULL;
            return 1;
        }
        unsigned int size = BATpacket_header.section_length + 3 - (BAT_section_Data_Path)->section_length;

        switch (size > ((*untreated_data_Path)->package_data_length - 4)? 1:0)
        {
            case 0:     //说明收了这个包就收齐 section 了
            {
                BAT_all_Data_Path.section_number++;
                //存储所有 section 数据
                memcpy(((BAT_section_Data_Path)->BAT_Data + (BAT_section_Data_Path)->section_length), (*untreated_data_Path)->untreated_data, size);
                (BAT_section_Data_Path)->section_length = size + (BAT_section_Data_Path)->section_length;

                break;
            }
            case 1:     //说明还需要后续包来组成 section
            {
                //将这个包所有的数据都存入 section_data[]
                memcpy(((BAT_section_Data_Path)->BAT_Data + (BAT_section_Data_Path)->section_length), (*untreated_data_Path)->untreated_data, (*untreated_data_Path)->package_data_length);
                (BAT_section_Data_Path)->section_length = (*untreated_data_Path)->package_data_length +  (BAT_section_Data_Path)->section_length;

                break;
            }
        }
    }

    if(BATpacket_header.section_length + 3 ==  (BAT_section_Data_Path)->section_length)
    {
        FILE* fp;
        int err = fopen_s(&fp, "BAT.txt", "w");
        if (err != 0) {
            printf("Error opening file: %d\n", err);
            return 0;
        }
        if(NULL == fp)
        {
            printf("BAT FILE not output");
            return 1;
        }
        fprintf_BAT_head(&BATpacket_header, fp);
        printf("\nsection%d is ok!, all section length is %d    (Analyse_BAT) \n",(BAT_section_Data_Path)->section_number, (BAT_section_Data_Path)->section_length);
        fprintf(fp, "\nsection%d is ok!, all section length is %d    (Analyse_BAT) \n",(BAT_section_Data_Path)->section_number, (BAT_section_Data_Path)->section_length);

        cJSON* section_data = cJSON_CreateArray();  //创建一个PAT_header节点
        cJSON_AddItemToObject(BAT_Section, "section_data", section_data); //将PAT_header加入到PAT中

        for(i = 0; i < (BAT_section_Data_Path)->section_length; i++)
        {
            printf("0x%02x ", (BAT_section_Data_Path)->BAT_Data[i]);
            fprintf(fp, "0x%02x ", (BAT_section_Data_Path)->BAT_Data[i]);

            cJSON* data = cJSON_CreateNumber((BAT_section_Data_Path)->BAT_Data[i]);
            cJSON_AddItemToArray(section_data, data);
        }
        printf("\n\n");
        fprintf(fp, "\n\n");
        //该位置为一个 section 收齐的位置，应该在此对收齐的 section 进行处理

        fclose(fp);

        free((BAT_section_Data_Path));
        (BAT_section_Data_Path) = NULL;
    }

    ts_json_str = cJSON_Print(ts_json);
    printf("add_BAT_JSON :\n %s \n", ts_json_str);
    return 1;
}

void Import_BAT_head(unsigned char* BAT_Data, BAT_packet_header *BATpacket_header, int j)
{
    BATpacket_header->table_id                      = BAT_Data[0];
    BATpacket_header->section_systax_indicator      =  (BAT_Data[1] >> 7) & 0x1;
    BATpacket_header->section_length                = (BAT_Data[1]&0xf) << 8 | BAT_Data[2];
//    BATpacket_header->bouquet_id                    = BAT_Data[0];
    BATpacket_header->version_number                = (BAT_Data[5] >> 1) & 0x1f;
    BATpacket_header->current_next_indicator        = BAT_Data[5] & 0x1;
    BATpacket_header->section_number                = BAT_Data[6];
    BATpacket_header->last_secton_number            = BAT_Data[7];
//    BATpacket_header->bouquet_descriptors_length    = BAT_Data[0];
//    BATpacket_header->transport_stream_loop_length  = BAT_Data[0];



    if(1 == j)
    {
        printf_BAT_head(BATpacket_header);
    }
}

void fprintf_BAT_head(BAT_packet_header *BATpacket_header, FILE *fp)
{
    fprintf(fp, "BATpacket_header->table_id                  = 0x%02x    (printf_BAT_head) \n", BATpacket_header->table_id);
    fprintf(fp, "BATpacket_header->section_systax_indicator  = 0x%02x    (printf_BAT_head) \n", BATpacket_header->section_systax_indicator);
    fprintf(fp, "BATpacket_header->section_length            = 0x%02x    (printf_BAT_head) \n", BATpacket_header->section_length);
    fprintf(fp, "BATpacket_header->version_number            = 0x%02x    (printf_BAT_head) \n", BATpacket_header->version_number);
    fprintf(fp, "BATpacket_header->current_next_indicator    = 0x%02x    (printf_BAT_head) \n", BATpacket_header->current_next_indicator);
    fprintf(fp, "BATpacket_header->section_number            = 0x%02x    (printf_BAT_head) \n", BATpacket_header->section_number);
    fprintf(fp, "BATpacket_header->last_secton_number        = 0x%02x    (printf_BAT_head) \n", BATpacket_header->last_secton_number);

    fprintf(fp, "\n");
}

void printf_BAT_head(BAT_packet_header *BATpacket_header)
{
    printf("BATpacket_header->table_id                  = 0x%02x    (printf_BAT_head) \n", BATpacket_header->table_id);
    printf("BATpacket_header->section_systax_indicator  = 0x%02x    (printf_BAT_head) \n", BATpacket_header->section_systax_indicator);
    printf("BATpacket_header->section_length            = 0x%02x    (printf_BAT_head) \n", BATpacket_header->section_length);
    printf("BATpacket_header->version_number            = 0x%02x    (printf_BAT_head) \n", BATpacket_header->version_number);
    printf("BATpacket_header->current_next_indicator    = 0x%02x    (printf_BAT_head) \n", BATpacket_header->current_next_indicator);
    printf("BATpacket_header->section_number            = 0x%02x    (printf_BAT_head) \n", BATpacket_header->section_number);
    printf("BATpacket_header->last_secton_number        = 0x%02x    (printf_BAT_head) \n", BATpacket_header->last_secton_number);

    printf("\n");
}


int Analyse_other_SDT(unsigned char* SDT_actual_Data)
{
    SDT_packet_header SDTpacket_header = {0};
    //写入表头结构体
    Import_SDT_head(SDT_actual_Data, &SDTpacket_header, 0);

    switch (first_import_SDT_other_version_number)
    {
        case 1:
        {
            SDT_other_version_number = SDTpacket_header.version_number;
            first_import_SDT_other_version_number = 0;
            break;
        }
        case 0:
        {
            if(SDT_other_version_number == SDTpacket_header.version_number)
            {
                return 1;   //版本号没发生改变，不需要重新获取
            }
            else
            {
                printf("SDT_other_version_number is change    (Analyse_other_SDT) \n");
                break;
            }
        }
    }
    printf_SDT_head(&SDTpacket_header);
    //此处将对剩余数据进行处理分析


    return 1;
}


int Analyse_actual_SDT(untreated_data **untreated_data_Path, int k)
{
    if(1 == k)  //若是首包
    {
        //是首包才写入表头结构体
        memset(&SDTpacket_header, 0, sizeof (SDT_packet_header));   //清结构体
        Import_SDT_head((*untreated_data_Path)->untreated_data, &SDTpacket_header, 0);

        switch (first_import_SDT_actual_version_number)
        {
            case 1:
            {
                SDT_actual_version_number = SDTpacket_header.version_number;
                first_import_SDT_actual_version_number = 0;
                
                SDT_Section[SDT_json_section_num] = cJSON_CreateObject();  //
                cJSON_AddItemToObject(SDT, "section 0", SDT_Section[SDT_json_section_num]);
                break;
            }
            case 0:
            {
                if(SDT_actual_version_number == SDTpacket_header.version_number)
                {
                    //判断 section 是否收齐
                    if (SDT_all_Data_Path.section_all_length == (SDT_all_Data_Path.section_number-1))
                    {
                        free((SDT_Section_Data_Path));
                        (SDT_Section_Data_Path) = NULL;
                        memset(&SDTpacket_header, 0, sizeof (SDT_packet_header));   //清结构体
                        SDT_section_all_collected_signs = 1;    //表示收齐了所有 section
                        return 1;   //版本号没发生改变，不需要重新获取
                    }
                    else
                    {
                        switch (SDT_json_section_num)
                        {
                        case 0:
                        {

                            SDT_Section[SDT_json_section_num] = cJSON_CreateObject();
                            cJSON_AddItemToObject(SDT, "section 0", SDT_Section[SDT_json_section_num]);
                            break;
                        }
                        case 1:
                        {
                            SDT_Section[SDT_json_section_num] = cJSON_CreateObject();
                            cJSON_AddItemToObject(SDT, "section 1", SDT_Section[SDT_json_section_num]);
                            break;
                        }
                        case 2:
                        {
                            SDT_Section[SDT_json_section_num] = cJSON_CreateObject();
                            cJSON_AddItemToObject(SDT, "section 2", SDT_Section[SDT_json_section_num]);
                            break;
                        }
                        case 3:
                        {
                            SDT_Section[SDT_json_section_num] = cJSON_CreateObject();
                            cJSON_AddItemToObject(SDT, "section 3", SDT_Section[SDT_json_section_num]);
                            break;
                        }
                        default:
                            break;
                        }
                        break;
                    }
                }
                else
                {
                    printf("SDT_actual_version_number is change    (Analyse_actual_SDT) \n");

                    //cJSON_Delete(SDT);
                    //SDT_json_sign = 1;

                    first_import_SDT_actual_version_number = 1;
                    SDT_all_Data_Path.section_number = 0;
                    SDT_all_Data_Path.section_all_length = 0;
                    SDT_section_all_collected_signs = 0;
                    break;
                }
            }
        }
        printf_SDT_head(&SDTpacket_header);
        //将数据加入 JSON
        
        cJSON* SDT_header = cJSON_CreateObject();  //创建一个PAT_header节点
        cJSON_AddItemToObject(SDT_Section[SDT_json_section_num], "SDT_header", SDT_header); //将PAT_header加入到PAT中

        //给PAT表头节点加入json数据
        cJSON_AddStringToObject(SDT_header, "table_name", "SDT");
        cJSON_AddNumberToObject(SDT_header, "table_id", SDTpacket_header.table_id);
        cJSON_AddNumberToObject(SDT_header, "section_systax_indicator", SDTpacket_header.section_systax_indicator);
        cJSON_AddNumberToObject(SDT_header, "section_length", SDTpacket_header.section_length);
        cJSON_AddNumberToObject(SDT_header, "transport_stream_id", SDTpacket_header.transport_stream_id);
        cJSON_AddNumberToObject(SDT_header, "version_number", SDTpacket_header.version_number);
        cJSON_AddNumberToObject(SDT_header, "current_next_indicator", SDTpacket_header.current_next_indicator);
        cJSON_AddNumberToObject(SDT_header, "section_number", SDTpacket_header.section_number);
        cJSON_AddNumberToObject(SDT_header, "last_secton_number", SDTpacket_header.last_secton_number);
        cJSON_AddNumberToObject(SDT_header, "original_nerwork_id", SDTpacket_header.original_nerwork_id);

        cJSON* services = cJSON_CreateArray();  //创建一个 section_data 节点
        cJSON_AddItemToObject(SDT_Section[SDT_json_section_num], "services", services); //将 section_data 加入到 PAT_Section_0 中

        cJSON* service_id = cJSON_CreateObject();
        cJSON_AddItemToArray(services, service_id);
        cJSON_AddNumberToObject(service_id, "service_id", 1);
        cJSON* service_id_array = cJSON_CreateArray();  //创建一个 section_data 节点
        cJSON_AddItemToObject(service_id, "service_data", service_id_array);

        cJSON* service_id_data = cJSON_CreateObject();
        cJSON_AddItemToArray(service_id_array, service_id_data);
        cJSON_AddNumberToObject(service_id_data, "eit_schedule_flag          = ", 1);
        cJSON_AddNumberToObject(service_id_data, "eit_present_following_flag = ", 2);
        cJSON* descriptors = cJSON_CreateArray();  //创建一个 section_data 节点
        cJSON_AddItemToObject(service_id_data, "descriptors", descriptors);
        cJSON* descriptors_data = cJSON_CreateObject();
        cJSON_AddItemToArray(descriptors, descriptors_data);
        cJSON_AddNumberToObject(descriptors_data, "descriptor_tag1 = ", 48);
        cJSON_AddNumberToObject(descriptors_data, "descriptor_tag2 = ", 49);
        cJSON_AddNumberToObject(descriptors_data, "descriptor_tag3 = ", 50);

        //无敌，彻底解析 services 后，就使用上下面的 json 结构

        service_id = cJSON_CreateObject();
        cJSON_AddItemToArray(services, service_id);
        cJSON_AddNumberToObject(service_id, "service_id", 2);
        service_id_array = cJSON_CreateArray();  //创建一个 section_data 节点
        cJSON_AddItemToObject(service_id, "service_data", service_id_array);

        service_id_data = cJSON_CreateObject();
        cJSON_AddItemToArray(service_id_array, service_id_data);
        cJSON_AddNumberToObject(service_id_data, "eit_schedule_flag          = ", 3);
        cJSON_AddNumberToObject(service_id_data, "eit_present_following_flag = ", 4);


        (SDT_Section_Data_Path) = malloc(sizeof (SDT_Section_Data) + (SDTpacket_header.section_length + 3) * sizeof (unsigned char));
        if (SDT_Section_Data_Path == NULL)
        {
            return 0;
        }

        (SDT_Section_Data_Path)->section_length = SDTpacket_header.last_secton_number;

        switch (SDTpacket_header.section_length > ((*untreated_data_Path)->package_data_length - 5)? 1:0)
        {
            case 0:     //一个包就是完整的section
            {
                SDT_all_Data_Path.section_number++;
                memcpy((SDT_Section_Data_Path)->SDT_Data, (*untreated_data_Path)->untreated_data, SDTpacket_header.section_length + 3);
                (SDT_Section_Data_Path)->section_length = SDTpacket_header.section_length + 3;
                (SDT_Section_Data_Path)->section_number = SDTpacket_header.section_number;

                break;
            }
            case 1:
            {
                //将这个包所有的数据都存入 section_data[]
                memcpy((SDT_Section_Data_Path)->SDT_Data, (*untreated_data_Path)->untreated_data, (*untreated_data_Path)->package_data_length);
                (SDT_Section_Data_Path)->section_length = (*untreated_data_Path)->package_data_length;
                (SDT_Section_Data_Path)->section_number = SDTpacket_header.section_number;

                //因为还没收齐，所以下一个包是这个包的继续数据，直接到次包处理
                break;
            }
        }

    }
    else if (0 == k)     //若是次包
    {
        if(1 == SDT_section_all_collected_signs)
        {
            free((SDT_Section_Data_Path));
            (SDT_Section_Data_Path) = NULL;
            return 1;
        }
        if(1 == first_import_SDT_actual_version_number)
            return 0;
        unsigned int size = SDTpacket_header.section_length + 3 - (SDT_Section_Data_Path)->section_length;

        switch (size > ((*untreated_data_Path)->package_data_length - 4)? 1:0)
        {
            case 0:     //说明收了这个包就收齐 section 了
            {
                SDT_all_Data_Path.section_number++;
                //存储所有 section 数据
                memcpy(((SDT_Section_Data_Path)->SDT_Data + (SDT_Section_Data_Path)->section_length), (*untreated_data_Path)->untreated_data, size);
                (SDT_Section_Data_Path)->section_length = size + (SDT_Section_Data_Path)->section_length;

                break;
            }
            case 1:     //说明还需要后续包来组成 section
            {
                //将这个包所有的数据都存入 section_data[]
                memcpy(((SDT_Section_Data_Path)->SDT_Data + (SDT_Section_Data_Path)->section_length), (*untreated_data_Path)->untreated_data, (*untreated_data_Path)->package_data_length);
                (SDT_Section_Data_Path)->section_length = (*untreated_data_Path)->package_data_length +  (SDT_Section_Data_Path)->section_length;

                break;
            }
        }
    }

    if(SDTpacket_header.section_length + 3 ==  (SDT_Section_Data_Path)->section_length)
    {
        FILE* fp;
        int err = fopen_s(&fp, "SDT.txt", "w");
        if (err != 0) {
            printf("Error opening file: %d\n", err);
            return 0;
        }
        if(NULL == fp)
        {
            printf("SDT FILE not output");
            return 1;
        }
        fprintf_SDT_head(&SDTpacket_header, fp);
        printf("\nsection%d is ok!, all section length is %d    (Analyse_actual_SDT) \n",(SDT_Section_Data_Path)->section_number, (SDT_Section_Data_Path)->section_length);
        fprintf(fp, "\nsection%d is ok!, all section length is %d    (Analyse_actual_SDT) \n",(SDT_Section_Data_Path)->section_number, (SDT_Section_Data_Path)->section_length);

        cJSON* section_data = cJSON_CreateArray();  //创建一个PAT_header节点
        cJSON_AddItemToObject(SDT_Section, "section_data", section_data); //将PAT_header加入到PAT中

        for(i = 0; i < (SDT_Section_Data_Path)->section_length; i++)
        {
            printf("0x%02x ", (SDT_Section_Data_Path)->SDT_Data[i]);
            fprintf(fp, "0x%02x ", (SDT_Section_Data_Path)->SDT_Data[i]);

            cJSON* data = cJSON_CreateNumber((SDT_Section_Data_Path)->SDT_Data[i]);
            cJSON_AddItemToArray(section_data, data);
        }
        printf("\n\n");
        fprintf(fp, "\n\n");
        //该位置为一个 section 收齐的位置，应该在此对收齐的 section 进行处理

        SDT_json_section_num++;

        fclose(fp);
        free((SDT_Section_Data_Path));
        (SDT_Section_Data_Path) = NULL;
    }

    //将全部数据存入 ts_json 根节点并输出
    ts_json_str = cJSON_Print(ts_json);
    printf("add_SDT_JSON :\n %s \n", ts_json_str);

    return 1;
}



void Import_SDT_head(unsigned char* SDT_actual_Data, SDT_packet_header *SDTpacket_header, int j)
{
    SDTpacket_header->table_id                  =   SDT_actual_Data[0];
    SDTpacket_header->section_systax_indicator  =  (SDT_actual_Data[1] >> 7) & 0x1;
    SDTpacket_header->section_length            = ((SDT_actual_Data[1]&0xf) << 8) | SDT_actual_Data[2];
    SDTpacket_header->version_number            =  (SDT_actual_Data[5] >> 1) & 0x1f;
    SDTpacket_header->current_next_indicator    =   SDT_actual_Data[5] & 0x1;
    SDTpacket_header->section_number            =   SDT_actual_Data[6];
    SDTpacket_header->last_secton_number        =   SDT_actual_Data[7];
    SDTpacket_header->original_nerwork_id       =  (SDT_actual_Data[8] << 8) | SDT_actual_Data[9];

    if(1 == j)
    {
        printf_SDT_head(SDTpacket_header);
    }

}

void fprintf_SDT_head(SDT_packet_header *SDTpacket_header, FILE *fp)
{
    fprintf(fp, "SDTpacket_header->table_id                  = 0x%02x    (printf_SDT_head) \n", SDTpacket_header->table_id);
    fprintf(fp, "SDTpacket_header->section_systax_indicator  = 0x%02x    (printf_SDT_head) \n", SDTpacket_header->section_systax_indicator);
    fprintf(fp, "SDTpacket_header->section_length            = 0x%02x    (printf_SDT_head) \n", SDTpacket_header->section_length);
    fprintf(fp, "SDTpacket_header->version_number            = 0x%02x    (printf_SDT_head) \n", SDTpacket_header->version_number);
    fprintf(fp, "SDTpacket_header->current_next_indicator    = 0x%02x    (printf_SDT_head) \n", SDTpacket_header->current_next_indicator);
    fprintf(fp, "SDTpacket_header->section_number            = 0x%02x    (printf_SDT_head) \n", SDTpacket_header->section_number);
    fprintf(fp, "SDTpacket_header->last_secton_number        = 0x%02x    (printf_SDT_head) \n", SDTpacket_header->last_secton_number);
    fprintf(fp, "SDTpacket_header->original_nerwork_id       = 0x%04x    (printf_SDT_head) \n", SDTpacket_header->original_nerwork_id);
    fprintf(fp, "\n");
}

void printf_SDT_head(SDT_packet_header *SDTpacket_header)
{
    printf("SDTpacket_header->table_id                  = 0x%02x    (printf_SDT_head) \n", SDTpacket_header->table_id);
    printf("SDTpacket_header->section_systax_indicator  = 0x%02x    (printf_SDT_head) \n", SDTpacket_header->section_systax_indicator);
    printf("SDTpacket_header->section_length            = 0x%02x    (printf_SDT_head) \n", SDTpacket_header->section_length);
    printf("SDTpacket_header->version_number            = 0x%02x    (printf_SDT_head) \n", SDTpacket_header->version_number);
    printf("SDTpacket_header->current_next_indicator    = 0x%02x    (printf_SDT_head) \n", SDTpacket_header->current_next_indicator);
    printf("SDTpacket_header->section_number            = 0x%02x    (printf_SDT_head) \n", SDTpacket_header->section_number);
    printf("SDTpacket_header->last_secton_number        = 0x%02x    (printf_SDT_head) \n", SDTpacket_header->last_secton_number);
    printf("SDTpacket_header->original_nerwork_id       = 0x%04x    (printf_SDT_head) \n", SDTpacket_header->original_nerwork_id);
    printf("\n");
}


//指针偏移函数，将ts_data经过 pointer_field 偏移后的数据重新赋值给柔性数组：
void shift_TS_SDT_data(untreated_data* (*untreated_data_Path), unsigned int payload_unit_start_indicator)
{
    int newsize = 0;

    switch (payload_unit_start_indicator)
    {
        case 1:
        {

            int pointer_field = (*untreated_data_Path)->untreated_data[4];

            newsize = ((*untreated_data_Path)->package_data_length - (pointer_field + 1 + 4));
            //printf("\n shift_newsize = %d     (shift_TS_CAT_data) \n", newsize);

            untreated_data* new_TDT_Data = malloc(sizeof (untreated_data) + newsize * sizeof (unsigned char));
            if (new_TDT_Data == NULL)
            {
                return;
            }
            memcpy(new_TDT_Data->untreated_data, ((*untreated_data_Path)->untreated_data + (pointer_field + 1 + 4)), newsize);  //复制内存时，应该从偏移后的位置开始复制
            new_TDT_Data->package_data_length = newsize;  //更新数据长度
            free(*untreated_data_Path);      //释放最开始的指针

            *untreated_data_Path = new_TDT_Data;      //数据指针重定向

            break;
        }

        case 0:
        {
            int pointer_field = 0;

            newsize = ((*untreated_data_Path)->package_data_length - (pointer_field + 0 + 4));
            untreated_data* new_TDT_Data = malloc(sizeof (untreated_data) + newsize * sizeof (unsigned char));
            if (new_TDT_Data == NULL)
            {
                return;
            }
            memcpy(new_TDT_Data->untreated_data, ((*untreated_data_Path)->untreated_data + (pointer_field + 0 + 4)), newsize);
            new_TDT_Data->package_data_length = newsize;  //更新数据长度
            free(*untreated_data_Path);      //释放最开始的指针

            *untreated_data_Path = new_TDT_Data;      //数据指针重定向

            break;
        }
    }
}

