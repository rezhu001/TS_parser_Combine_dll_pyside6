#include "TS_NIT.h"

int NIT_json_sign = 1;
cJSON* NIT = NULL;  //
cJSON* NIT_Section[4] = {NULL};  //
int NIT_json_section_num = 0;


NIT_Section_data* NIT_Section_data_path = NULL;     //存放section data
NIT_package_data* NIT_packagedata_path = NULL;
NIT_ALL_Data NIT_ALL_Data_path = {0};               //存放section
NIT_packet_header NIT_packetheader = {0};           //全局结构体 声明顺便初始化为0

int nit_version_number = 0;
int first_import_nit_version_number = 1;
int section_all_collected_signs_nit = 0;




int TS_NIT_Analyse(unsigned char *packetbuffer,unsigned int package_length)
{
    if (NIT_json_sign == 1)
    {
        NIT = cJSON_CreateObject();  //
        cJSON_AddItemToObject(ts_json, "NIT", NIT); //
        NIT_json_sign = 0;
    }

    TS_packet_header TSpackethead = {0};
    Import_package_head(&TSpackethead, packetbuffer,0);

    if(0x0010 != TSpackethead.PID)
        return 0;
    if(package_length > 204)
        return 0;

    NIT_packagedata_path = malloc(sizeof (NIT_package_data) + package_length * sizeof (unsigned char));
    NIT_packagedata_path->package_data_length = package_length;
    memcpy(NIT_packagedata_path->package_data, packetbuffer, package_length);

    shift_NIT_data(&NIT_packagedata_path, TSpackethead.payload_unit_start_indicator);

    if(1 == TSpackethead.payload_unit_start_indicator)  //首包处理
    {
        //是首包，写 Section 的包头
        memset(&NIT_packetheader, 0, sizeof (NIT_packet_header));//结构体清零
        Import_NIT_head(NIT_packagedata_path->package_data, &NIT_packetheader, 0);



        //首包处理,判断table_id
        if(0x40 != NIT_packetheader.table_id)
        {
            printf("table_id error, not is NIT.table_id  (TS_NIT_Analyse) \n");
            return 0;
        }

        //二： 判断 current_next_indicatior 这个表是否可用
        if(0 == NIT_packetheader.current_next_indicator)
        {
            printf("CAT_Data is N/A     (TS_NIT_Analyse) \n");
            return 0;
        }

        //判断 首段首包 和 版本是否被更新
        switch (first_import_nit_version_number)    // 1:需要重新更新版本号 0:不用更新，光做判断
        {
            case 1:
            {
                nit_version_number = NIT_packetheader.version_number;
                first_import_nit_version_number = 0;

                NIT_Section[NIT_json_section_num] = cJSON_CreateObject();
                cJSON_AddItemToObject(NIT, "section 0", NIT_Section[NIT_json_section_num]);
                //printf_NIT_data(NIT_packetheader);
                break;
            }
            case 0:
            {
                if(nit_version_number == NIT_packetheader.version_number)   //版本号未改变
                {
                    //判断section是否收齐
                    if(NIT_ALL_Data_path.section_all_number == (NIT_ALL_Data_path.section_number-1))    //判断所有的 section 是否收齐
                    {
                        free(NIT_Section_data_path);//
                        free(NIT_packagedata_path);
                        NIT_Section_data_path = NULL;
                        NIT_packagedata_path = NULL;
                        memset(&NIT_packetheader, 0, sizeof (NIT_packet_header));//结构体清零
                        section_all_collected_signs_nit = 1;
                        return 1;   //版本号没发生改变，且section收齐了，所以该表格不需要重新更新，函数返回
                    }
                    else
                    {
                        switch (NIT_json_section_num)
                        {
                        case 0:
                        {
                            
                            NIT_Section[NIT_json_section_num] = cJSON_CreateObject();
                            cJSON_AddItemToObject(NIT, "section 0", NIT_Section[NIT_json_section_num]);
                            break;
                        }
                        case 1:
                        {
                            NIT_Section[NIT_json_section_num] = cJSON_CreateObject();
                            cJSON_AddItemToObject(NIT, "section 1", NIT_Section[NIT_json_section_num]);
                            break;
                        }
                        case 2:
                        {
                            NIT_Section[NIT_json_section_num] = cJSON_CreateObject();
                            cJSON_AddItemToObject(NIT, "section 2", NIT_Section[NIT_json_section_num]);
                            break;
                        }
                        case 3:
                        {
                            NIT_Section[NIT_json_section_num] = cJSON_CreateObject();
                            cJSON_AddItemToObject(NIT, "section 3", NIT_Section[NIT_json_section_num]);
                            break;
                        }
                        default:
                            break;
                        }
                        break;  //没收齐 section 故推出 switch 继续收集
                    }
                }
                else    //版本号改变
                {
                    printf("NIT_version_number is change    (TS_CAT_Analyse) \n");
                    first_import_nit_version_number = 1;    //使能重新更新版本号标志为 1
                    NIT_ALL_Data_path.section_all_number = 0;
                    NIT_ALL_Data_path.section_number = 0;
                    section_all_collected_signs_nit = 0;
                    break;
                }
            }
        }

        cJSON* NIT_header = cJSON_CreateObject();
        cJSON_AddItemToObject(NIT_Section[NIT_json_section_num], "NIT_header", NIT_header);

        cJSON_AddStringToObject(NIT_header, "table_name", "NIT");
        cJSON_AddNumberToObject(NIT_header, "table_id", NIT_packetheader.table_id);
        cJSON_AddNumberToObject(NIT_header, "section_systax_indicator", NIT_packetheader.section_systax_indicator);
        cJSON_AddNumberToObject(NIT_header, "section_length", NIT_packetheader.section_length);
        cJSON_AddNumberToObject(NIT_header, "network_id", NIT_packetheader.network_id);
        cJSON_AddNumberToObject(NIT_header, "version_number", NIT_packetheader.version_number);
        cJSON_AddNumberToObject(NIT_header, "current_next_indicator", NIT_packetheader.current_next_indicator);
        cJSON_AddNumberToObject(NIT_header, "section_number", NIT_packetheader.section_number);
        cJSON_AddNumberToObject(NIT_header, "last_secton_number", NIT_packetheader.last_secton_number);
        cJSON_AddNumberToObject(NIT_header, "network_descriptors_length", NIT_packetheader.network_descriptors_length);


        //判断 NIT_packetheader.section_length 多大，应该申请多大的空间，该空间包括了表头数据
        NIT_Section_data_path = malloc(sizeof (NIT_Section_data) + (NIT_packetheader.section_length + 3) * sizeof (unsigned char));
        NIT_ALL_Data_path.section_all_number = NIT_packetheader.last_secton_number;

        //用 NIT_packetheader.section_length 判断这个首包是否为一个完整的 section 还是需要和后续包组成 section
        switch ((NIT_packetheader.section_length > (package_length - 5))? 1:0)
        {
            case 0: //该首包就是完整的 section
            {
                //说明这个 section 收齐了
                NIT_ALL_Data_path.section_number++;     //收到的 section 数加一
                //存储所有 section 数据
                //存储带表头的数据一块存入
                memcpy(NIT_Section_data_path->NIT_Section_data, NIT_packagedata_path->package_data, NIT_packetheader.section_length + 3);
                NIT_Section_data_path->section_length = NIT_packetheader.section_length + 3;
                NIT_Section_data_path->section_number = NIT_packetheader.section_number;

                break;
            }
            case 1: //说明需要多个包来组成 section
            {
                //将这个包所有的数据都存入 section_data[]
                memcpy(NIT_Section_data_path->NIT_Section_data, NIT_packagedata_path->package_data, NIT_packagedata_path->package_data_length);
                NIT_Section_data_path->section_length = NIT_packagedata_path->package_data_length;
                NIT_Section_data_path->section_number = NIT_packetheader.section_number;

                //因为还没收齐，所以下一个包是这个包的继续数据，直接到次包处理
                break;
            }
        }

    }
    else    //次包处理
    {
        if(1 == section_all_collected_signs_nit)
        {
            free(NIT_Section_data_path);//
            free(NIT_packagedata_path);
            NIT_Section_data_path = NULL;
            NIT_packagedata_path = NULL;
            return 1;
        }
        unsigned int size = NIT_packetheader.section_length + 3 - NIT_Section_data_path->section_length;
        //次包就不用输入结构体，判断总共的 NIT_packetheader.section_length 减去 已经存入了的 NIT_packagedata_path->package_data_length 是否仍然大于一个包
        switch (( size > (package_length - 4))? 1:0 )
        {
            case 0: //说明收了这个包就收齐 section 了
            {
                NIT_ALL_Data_path.section_number++;     //收到的 section 数加一
                //存储所有 section 数据
                memcpy((NIT_Section_data_path->NIT_Section_data + NIT_Section_data_path->section_length), NIT_packagedata_path->package_data, size);
                NIT_Section_data_path->section_length = size + NIT_Section_data_path->section_length;
                break;
            }
            case 1: //说明还需要后续包来组成 section
            {
                //将这个包所有的数据都存入 section_data[]
                memcpy((NIT_Section_data_path->NIT_Section_data + NIT_Section_data_path->section_length), NIT_packagedata_path->package_data, NIT_packagedata_path->package_data_length);
                NIT_Section_data_path->section_length = NIT_packagedata_path->package_data_length + NIT_Section_data_path->section_length;

                break;
            }
        }
    }

    if(NIT_packetheader.section_length + 3 == NIT_Section_data_path->section_length)
    {

        FILE* fp;
        int err = fopen_s(&fp, "NIT.txt", "a");
        if (err != 0) {
            printf("Error opening file: %d\n", err);
            return 0;
        }
        if(NULL == fp)
        {
            printf("NIT FILE not output");
            return 1;
        }


        printf_NIT_data(NIT_packetheader);
        fprintf_NIT_data(NIT_packetheader, fp);
        printf("\nsection%d is ok!, all section length is %d    (TS_NIT_Analyse) \n",NIT_Section_data_path->section_number, NIT_Section_data_path->section_length);
        fprintf(fp, "\nsection%d is ok!, all section length is %d    (TS_NIT_Analyse) \n",NIT_Section_data_path->section_number, NIT_Section_data_path->section_length);

        for(i = 0; i < NIT_Section_data_path->section_length; i++)
        {
            printf("0x%02x ", NIT_Section_data_path->NIT_Section_data[i]);
            fprintf(fp, "0x%02x ", NIT_Section_data_path->NIT_Section_data[i]);
        }
        printf("\n\n");
        fprintf(fp, "\n\n");
        //该位置为一个 section 收齐的位置，应该在此对收齐的 section 进行处理
        NIT_json_section_num++;
        

        fclose(fp);

        free(NIT_Section_data_path);
        NIT_Section_data_path = NULL;
    }



    //将全部数据存入 ts_json 根节点并输出
    ts_json_str = cJSON_Print(ts_json);
    printf("add_NIT_JSON :\n %s \n", ts_json_str);

    free(NIT_packagedata_path);
    NIT_packagedata_path = NULL;
    return 1;
}


void Import_NIT_head(unsigned char *NIT_package_data, NIT_packet_header* NIT_packetheader, int i)
{
    NIT_packetheader->table_id                          =   NIT_package_data[0];
    NIT_packetheader->section_systax_indicator          =   NIT_package_data[1] >> 7;
    NIT_packetheader->section_length                    = ((NIT_package_data[1] & 0x0f) << 8) | NIT_package_data[2];
    NIT_packetheader->network_id                        = ( NIT_package_data[3] << 8 ) | NIT_package_data[4];
    NIT_packetheader->version_number                    = ( NIT_package_data[5] >> 1 ) & 0x1f;
    NIT_packetheader->current_next_indicator            = ( NIT_package_data[5] & 0x1);
    NIT_packetheader->section_number                    =   NIT_package_data[6];
    NIT_packetheader->last_secton_number                =   NIT_package_data[7];
    NIT_packetheader->network_descriptors_length        = ( NIT_package_data[8] & 0x0f) << 8 | NIT_package_data[9];

    if(1 == i)
    {
        printf_NIT_data(*NIT_packetheader);
    }
}

void fprintf_NIT_data(NIT_packet_header NIT_packetheader, FILE *fp)
{
    fprintf(fp, "NIT_packetheader->table_id                          = 0x%02x  (printf_NIT_data) \n", NIT_packetheader.table_id);
    fprintf(fp, "NIT_packetheader->section_systax_indicator          = 0x%02x  (printf_NIT_data) \n", NIT_packetheader.section_systax_indicator);
    fprintf(fp, "NIT_packetheader->section_length                    = 0x%02x  (printf_NIT_data) \n", NIT_packetheader.section_length);
    fprintf(fp, "NIT_packetheader->network_id                        = 0x%02x  (printf_NIT_data) \n", NIT_packetheader.network_id);
    fprintf(fp, "NIT_packetheader->version_number                    = 0x%02x  (printf_NIT_data) \n", NIT_packetheader.version_number);
    fprintf(fp, "NIT_packetheader->current_next_indicator            = 0x%02x  (printf_NIT_data) \n", NIT_packetheader.current_next_indicator);
    fprintf(fp, "NIT_packetheader->section_number                    = 0x%02x  (printf_NIT_data) \n", NIT_packetheader.section_number);
    fprintf(fp, "NIT_packetheader->last_secton_number                = 0x%02x  (printf_NIT_data) \n", NIT_packetheader.last_secton_number);
    fprintf(fp, "NIT_packetheader->network_descriptors_length        = 0x%02x  (printf_NIT_data) \n", NIT_packetheader.network_descriptors_length);
    fprintf(fp, "\n");
}

void printf_NIT_data(NIT_packet_header NIT_packetheader)
{
    printf("NIT_packetheader->table_id                          = 0x%02x  (printf_NIT_data) \n", NIT_packetheader.table_id);
    printf("NIT_packetheader->section_systax_indicator          = 0x%02x  (printf_NIT_data) \n", NIT_packetheader.section_systax_indicator);
    printf("NIT_packetheader->section_length                    = 0x%02x  (printf_NIT_data) \n", NIT_packetheader.section_length);
    printf("NIT_packetheader->network_id                        = 0x%02x  (printf_NIT_data) \n", NIT_packetheader.network_id);
    printf("NIT_packetheader->version_number                    = 0x%02x  (printf_NIT_data) \n", NIT_packetheader.version_number);
    printf("NIT_packetheader->current_next_indicator            = 0x%02x  (printf_NIT_data) \n", NIT_packetheader.current_next_indicator);
    printf("NIT_packetheader->section_number                    = 0x%02x  (printf_NIT_data) \n", NIT_packetheader.section_number);
    printf("NIT_packetheader->last_secton_number                = 0x%02x  (printf_NIT_data) \n", NIT_packetheader.last_secton_number);
    printf("NIT_packetheader->network_descriptors_length        = 0x%02x  (printf_NIT_data) \n", NIT_packetheader.network_descriptors_length);
    printf("\n");
}

//指针偏移函数，将ts_data经过 pointer_field 偏移后的数据重新赋值给柔性数组：
void shift_NIT_data(NIT_package_data* (*NIT_packagedata_path), unsigned int payload_unit_start_indicator)
{
    int newsize = 0;

    switch (payload_unit_start_indicator)
    {
        case 1:
        {
            int pointer_field = (*NIT_packagedata_path)->package_data[4];

            newsize = ((*NIT_packagedata_path)->package_data_length - (pointer_field + 1 + 4));

            //printf("\n shift_newsize = %d     (shift_ts_data) \n", newsize);

            NIT_package_data* new_NIT_package_Data = malloc(sizeof (NIT_package_data) + newsize * sizeof (unsigned char));
            if (new_NIT_package_Data == NULL)
            {
                return;
            }

            memcpy(new_NIT_package_Data->package_data, ((*NIT_packagedata_path)->package_data + (pointer_field + 1 + 4)), newsize);  //复制内存时，应该从偏移后的位置开始复制
            new_NIT_package_Data->package_data_length = newsize;  //更新数据长度

            free(*NIT_packagedata_path);      //释放最开始的指针
            *NIT_packagedata_path = new_NIT_package_Data;      //数据指针重定向

            break;
        }

        case 0:
        {
            int pointer_field = 0;
            //无 pointer_field 则包头数据后全为负载数据，将负载数据导入 PAT_Data[] 数组

            newsize = ((*NIT_packagedata_path)->package_data_length - (pointer_field + 0 + 4));
            NIT_package_data* new_NIT_package_Data = malloc(sizeof (NIT_package_data) + newsize * sizeof (unsigned char));
            if (new_NIT_package_Data == NULL)
            {
                return;
            }

            memcpy(new_NIT_package_Data->package_data, ((*NIT_packagedata_path)->package_data + (pointer_field + 0 + 4)), newsize);
            new_NIT_package_Data->package_data_length = newsize;  //更新数据长度

            free(*NIT_packagedata_path);      //释放最开始的指针
            *NIT_packagedata_path = new_NIT_package_Data;      //数据指针重定向

            break;
        }
    }

    //printf("shift_ts_data is over (shift_ts_data) \n\n");
}
