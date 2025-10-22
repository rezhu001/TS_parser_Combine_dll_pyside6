#include "TS_PMT.h"


unsigned char* descriptor1_data = NULL;   //循环 1 指针
unsigned char* components_data  = NULL;   //循环 2 指针
PMT_Data* PMT_Data_path = NULL;     //重要结构体指针，传递中大量对其操作

int PMT_json_sign = 1;
cJSON* PMT = NULL;  //
cJSON* program[8] = { NULL };  //
int PMT_json_prigram_num = 0;

extern PMT_PID PMT_PID_Data;

//获取某个PMT_PID的TS包
int TS_PMT_Analyse(int PMT_PID, int Program_number, unsigned char *packetbuffer, int package_length, int num)
{
    if (PMT_json_sign == 1)
    {
        PMT = cJSON_CreateObject();  //
        cJSON_AddItemToObject(ts_json, "PMT", PMT); //
        PMT_json_sign = 0;
    }

    free(PMT_Data_path);
    free(descriptor1_data);
    free(components_data);

    TS_packet_header  TSpackethead = {0};                   //初始化包头结构体

    //printf("Import_package_head     (TS_PAT_Analyse) \n");
    Import_package_head(&TSpackethead,  packetbuffer, 0);  //将结构体数据输入创建的包头结构体


    if(package_length > 204)
        return 0;

    //初始化PMT结构体
    PMT_Data* PMT_Data_path = malloc(sizeof (PMT_Data) + package_length * sizeof (unsigned char));
    if (PMT_Data_path == NULL)
    {
        return 0;
    }

    memcpy(PMT_Data_path->PMT_Data, packetbuffer, package_length);
    PMT_Data_path->Program_number = Program_number;
    PMT_Data_path->PMT_PID = PMT_PID;
    PMT_Data_path->section_all_length = package_length;

    //偏移数据
    shift_PMT_data(&PMT_Data_path, TSpackethead.payload_unit_start_indicator);

    //初始化PMT结构体
    PMT_packet_header PMTpacket_header = {0};

    //数据写入结构体
    Import_PMT_head(PMT_Data_path->PMT_Data, &PMTpacket_header, 1);
    //此时指针应该在TS包的负载第一位

    if(1 == TSpackethead.payload_unit_start_indicator)
    {
        //首包处理
        //二： 判断 current_next_indicatior 这个表是否可用
        if(0 == PMTpacket_header.current_next_indicator)
        {
            printf("PMT_Data is N/A     (TS_PMT_Analyse) \n");
            return 0;
        }

        //其实前面应该加上 section_length 长度判断，若小于一个包就可以直接进入偏移到循环开头,data 也进行了偏移，均为循环数据内容
        truncature_package_get_section2(&PMT_Data_path, PMTpacket_header.section_length);    //偏移，前向判断

        FILE* fp;
        int err = fopen_s(&fp, "PMT.txt", "a");
        if (err != 0) {
            printf("Error opening file: %d\n", err);
            return 0;
        }
        if(NULL == fp)
        {
            printf("PMT FILE not output");
            return 1;
        }
        printf_PMT_Data(PMTpacket_header);
        fprintf_PMT_Data(PMTpacket_header, fp);

        switch (PMT_json_prigram_num)
        {
        case 0:
        {
            program[PMT_json_prigram_num] = cJSON_CreateObject();
            cJSON_AddItemToObject(PMT, "program 0", program[PMT_json_prigram_num]);
            break;
        }
        case 1:
        {
            program[PMT_json_prigram_num] = cJSON_CreateObject();
            cJSON_AddItemToObject(PMT, "program 1", program[PMT_json_prigram_num]);
            break;
        }
        case 2:
        {
            program[PMT_json_prigram_num] = cJSON_CreateObject();
            cJSON_AddItemToObject(PMT, "program 2", program[PMT_json_prigram_num]);
            break;
        }
        case 3:
        {
            program[PMT_json_prigram_num] = cJSON_CreateObject();
            cJSON_AddItemToObject(PMT, "program 3", program[PMT_json_prigram_num]);
            break;
        }
        case 4:
        {
            program[PMT_json_prigram_num] = cJSON_CreateObject();
            cJSON_AddItemToObject(PMT, "program 4", program[PMT_json_prigram_num]);
            break;
        }
        case 5:
        {
            program[PMT_json_prigram_num] = cJSON_CreateObject();
            cJSON_AddItemToObject(PMT, "program 5", program[PMT_json_prigram_num]);
            break;
        }
        case 6:
        {
            program[PMT_json_prigram_num] = cJSON_CreateObject();
            cJSON_AddItemToObject(PMT, "program 6", program[PMT_json_prigram_num]);
            break;
        }
        case 7:
        {
            program[PMT_json_prigram_num] = cJSON_CreateObject();
            cJSON_AddItemToObject(PMT, "program 7", program[PMT_json_prigram_num]);
            break;
        }
        default:
            break;
        }

        cJSON_AddNumberToObject(program[PMT_json_prigram_num], "program_num: ", PMT_PID_Data.Program_number[num]);
        cJSON_AddNumberToObject(program[PMT_json_prigram_num], "program_PID: ", PMT_PID);

        cJSON* PMT_header = cJSON_CreateObject();  //创建一个PAT_header节点
        cJSON_AddItemToObject(program[PMT_json_prigram_num], "PMT_header", PMT_header); //将PAT_header加入到PAT中

        cJSON_AddStringToObject(PMT_header, "table_name", "PMT");
        cJSON_AddNumberToObject(PMT_header, "table_id", PMTpacket_header.table_id);
        cJSON_AddNumberToObject(PMT_header, "section_systax_indicator", PMTpacket_header.section_systax_indicator);
        cJSON_AddNumberToObject(PMT_header, "section_length", PMTpacket_header.section_length);
        cJSON_AddNumberToObject(PMT_header, "program_number", PMTpacket_header.program_number);
        cJSON_AddNumberToObject(PMT_header, "version_number", PMTpacket_header.version_number);
        cJSON_AddNumberToObject(PMT_header, "current_next_indicator", PMTpacket_header.current_next_indicator);
        cJSON_AddNumberToObject(PMT_header, "section_number", PMTpacket_header.section_number);
        cJSON_AddNumberToObject(PMT_header, "last_secton_number", PMTpacket_header.last_secton_number);
        cJSON_AddNumberToObject(PMT_header, "PCR_PID", PMTpacket_header.PCR_PID);
        cJSON_AddNumberToObject(PMT_header, "program_info_length", PMTpacket_header.program_info_length);


        for(i = 0; i < PMT_Data_path->section_all_length; i++)
        {
            printf("0x%02x ", PMT_Data_path->PMT_Data[i]);
            fprintf(fp, "0x%02x ", PMT_Data_path->PMT_Data[i]);
        }

        printf("\n\n");
        fprintf(fp, "\n\n");
        fclose(fp);

        if(PMTpacket_header.program_info_length > 0)        //若有节目信息长度，则有描述子1 循环1
        {
            descriptor1_data = malloc(sizeof (unsigned char) * PMTpacket_header.program_info_length);
            memcpy(descriptor1_data, PMT_Data_path->PMT_Data, PMTpacket_header.program_info_length);    //导入描述子1的数据
            //解析PMT descripto1
            analysis_PMT_descriptor1(descriptor1_data, PMTpacket_header.program_info_length);
        }
        else
        {
            printf("don't have descriptor1_data");
        }


        int components_data_size = PMT_Data_path->section_all_length - PMTpacket_header.program_info_length; //含CRC
        components_data = malloc(sizeof (char) * components_data_size);
        memcpy(components_data, PMT_Data_path->PMT_Data + PMTpacket_header.program_info_length, components_data_size);

        //解析PMT components_data ：
            analysis_PMT_descriptor2(components_data, components_data_size);

    }
    else if (0 == TSpackethead.payload_unit_start_indicator)
    {
        //次包处理
        printf("the package not first!  (TS_PMT_Analyse) \n");
        return 0;
    }

    if(PMT_json_prigram_num < 7)
        PMT_json_prigram_num++;

    //将全部数据存入 ts_json 根节点并输出
    ts_json_str = cJSON_Print(ts_json);
    printf("add_PMT_JSON :\n %s \n", ts_json_str);

    return 1;
}





//对第一个循环 描述子进行分析
void analysis_PMT_descriptor1(unsigned char* descriptor1_data, int program_info_length)
{   
    printf(" \n descriptor1_data = \n ");
    for(i = 0; i < program_info_length; i++)
    {
        printf(" 0x%02x ", descriptor1_data[i]);
    }

    printf("\n program_info_descriprors \n");
}



//对第二个循环 PMT_components进行分析
void analysis_PMT_descriptor2(unsigned char* components_data, int components_data_size)
{

    //memset(&PMT_components, 0, sizeof (PMT_components));    //结构体所有的值赋 0
    
    printf("components_data_size is  =  %d ", components_data_size);

    int stream_tpye_number = 0;
    while(0 != components_data_size)
    {
        PMT_components* PMTcomponents = malloc(sizeof (PMT_components) + components_data_size * sizeof (unsigned char));
        if (PMTcomponents == NULL)
        {
            return;
        }

        PMTcomponents->stream_type     =   components_data[0];
        //PMTcomponents->reserved1       =   components_data[1] >> 12;
        PMTcomponents->elementary_PID  = ((components_data[1] & 0x1f) << 8) | components_data[2];
        PMTcomponents->reserved2       =   components_data[3];
        PMTcomponents->ES_info_length  = ((components_data[3] & 0xf ) << 8) | components_data[4];



        //将柔性数组大小进行修改，一开始设置了全部的大小，由于存储的是未解析的 descriptor_data
        //所以其大小应该由 ES_info_length 确定，故使用 ES_info_length 调整其大小
        Resize_descriptor_data(&PMTcomponents, PMTcomponents->ES_info_length);

        components_data += 5;   //数据指针向后移动，移动到 descriptor 的数据
        memcpy(PMTcomponents->descriptor_data, components_data, PMTcomponents->ES_info_length); //写入数据
        components_data += PMTcomponents->ES_info_length;   //指针继续跳过 descriptor 数据，到达下一个 es descriptor 开头

        components_data_size -= (5 + PMTcomponents->ES_info_length);

        //此处可以将所有的 descriptor
        PMTcomponents->stream_tpye_number = stream_tpye_number;

        stream_tpye_number++;

        //输出 components
        printf_PMT_components(PMTcomponents, 0);

        //返回 desciptor 数据，交给 desciptor 函数分析
        //还未编写

        if(4 == components_data_size)
        {
            printf("CRC = 0x%02x 0x%02x 0x%02x 0x%02x \n",components_data[0], components_data[1], components_data[2], components_data[3]);
            break;
        }

        if(components_data_size <= 0)
        {
            break;
        }
        free(PMTcomponents);
    }
}

//输出components,这里需要新增很多新判断，并且加入描述子结构体判断
void printf_PMT_components(PMT_components* PMTcomponents, int output_bit_data)
{
    switch (PMTcomponents->stream_type)
    {
        case 0x00:
        {

            break;
        }
        case 0x01:
        {

            break;
        }
        case 0x02:
        {
            printf("\nstream_type = 0x%02x ===> 'ISO/IEC 13818-2 Video'     (printf_PMT_components) \n", PMTcomponents->stream_type);
            break;
        }
        case 0x03:
        {

            break;
        }
        case 0x04:
        {
            printf("\nstream_type = 0x%02x ===> 'ISO/IEC 13818-3 Audio'     (printf_PMT_components) \n", PMTcomponents->stream_type);
            break;
        }
    }

    printf("elementary_PID      = 0x%02x     (printf_PMT_components) \n", PMTcomponents->elementary_PID);
    printf("ES_info_length      = 0x%02x     (printf_PMT_components) \n", PMTcomponents->ES_info_length);


    if(1 == output_bit_data)
    {
        printf("descriptor_data :\n");
        for(k = 0; k < PMTcomponents->ES_info_length; k++)
        {
            printf(" descriptor_data[%d] = 0x%02x ", k, PMTcomponents->descriptor_data[k]);
        }
    }

    printf("stream_tpye_number  = %d        (printf_PMT_components) \n\n", PMTcomponents->stream_tpye_number);
}

//调整第二个循环 PMT_components 解析中，柔性数组中 descriptor_data 大小
//输入参数为第二个循环分析中 创建的柔性数组，还有需要调整的数组大小 ES_info_length
void Resize_descriptor_data(PMT_components* (*PMTcomponents), unsigned int ES_info_length)
{

    int new_size = ES_info_length;
    PMT_components* new_PMTcomponents = malloc(sizeof (PMT_components) + new_size * sizeof (unsigned char));

    if (new_PMTcomponents == NULL)
    {
        return;
    }

    new_PMTcomponents->stream_type = (*PMTcomponents)->stream_type;
    new_PMTcomponents->reserved1 = (*PMTcomponents)->reserved1;
    new_PMTcomponents->elementary_PID = (*PMTcomponents)->elementary_PID;
    new_PMTcomponents->reserved2 = (*PMTcomponents)->reserved2;
    new_PMTcomponents->ES_info_length = (*PMTcomponents)->ES_info_length;

    free(*PMTcomponents);
    *PMTcomponents = new_PMTcomponents;
}


//section 小于一个 package，过小，前向截取
void truncature_package_get_section2(PMT_Data* (*Pmt_Data_Path), int section_length)
{
    int size = section_length - 9;      //for循环在 section_length 后9个字节后
    PMT_Data* new_Data_Path = malloc(sizeof (PMT_Data) + size * sizeof (unsigned char));
    if (new_Data_Path == NULL)
    {
        return;
    }
    memcpy(new_Data_Path->PMT_Data, (*Pmt_Data_Path)->PMT_Data + 12, size); //指针往后 9 + 3
    new_Data_Path->section_all_length = size;
    new_Data_Path->PMT_PID = (*Pmt_Data_Path)->PMT_PID;
    new_Data_Path->Program_number = (*Pmt_Data_Path)->Program_number;


    free(*Pmt_Data_Path);

    *Pmt_Data_Path = new_Data_Path;
}



// PAT 包写入结构体函数，将包数据写入结构体
//输入除去TS包头的PMT数据指针，对其结构体进行初始化赋值
void Import_PMT_head(unsigned char *PMT_Data, PMT_packet_header* PMTpacket_header, int i)
{
    //
    PMTpacket_header->table_id                  =   PMT_Data[0];
    PMTpacket_header->section_systax_indicator  =   PMT_Data[1] >> 7;
    PMTpacket_header->zero                      =   PMT_Data[1] >>6 & 0X1;
    PMTpacket_header->reserved_1                =   PMT_Data[1] >> 4 & 0x03;
    PMTpacket_header->section_length            = ((PMT_Data[1] & 0x0f) << 8) | PMT_Data[2];
    PMTpacket_header->program_number            = ( PMT_Data[3] << 8 ) | PMT_Data[4];
    PMTpacket_header->reserved_2                =   PMT_Data[5] >> 6;
    PMTpacket_header->version_number            = ( PMT_Data[5] >> 1 ) & 0x1f;
    PMTpacket_header->current_next_indicator    = ( PMT_Data[5] & 0x1);
    PMTpacket_header->section_number            =   PMT_Data[6];
    PMTpacket_header->last_secton_number        =   PMT_Data[7];
    PMTpacket_header->reserved_3                =   PMT_Data[5]>>5;
    PMTpacket_header->PCR_PID                   = ((PMT_Data[8] & 0x1f) << 8 | PMT_Data[9]);
    PMTpacket_header->reserved_4                =   PMT_Data[10] >> 4;
    PMTpacket_header->program_info_length       = ((PMT_Data[10] & 0xf) << 8 | PMT_Data[11]);

    if(1 == i)
    {
        //printf_PMT_Data(*PMTpacket_header);
    }
}

//打印输出PMT头结构体
void fprintf_PMT_Data(PMT_packet_header PMTpacket_header, FILE *fp)
{
    fprintf(fp, "PMTpacket_header.table_id                   = 0x%02x  (printf_PMT_Data) \n", PMTpacket_header.table_id);
    fprintf(fp, "PMTpacket_header.section_systax_indicator   = 0x%02x  (printf_PMT_Data) \n", PMTpacket_header.section_systax_indicator);
    fprintf(fp, "PMTpacket_header.section_length             = 0x%02x  (printf_PMT_Data) \n", PMTpacket_header.section_length);
    fprintf(fp, "PMTpacket_header.program_number             = 0x%02x  (printf_PMT_Data) \n", PMTpacket_header.program_number);
    fprintf(fp, "PMTpacket_header.version_number             = 0x%02x  (printf_PMT_Data) \n", PMTpacket_header.version_number);
    fprintf(fp, "PMTpacket_header.current_next_indicator     = 0x%02x  (printf_PMT_Data) \n", PMTpacket_header.current_next_indicator);
    fprintf(fp, "PMTpacket_header.section_number             = 0x%02x  (printf_PMT_Data) \n", PMTpacket_header.section_number);
    fprintf(fp, "PMTpacket_header.last_secton_number         = 0x%02x  (printf_PMT_Data) \n", PMTpacket_header.last_secton_number);
    fprintf(fp, "PMTpacket_header.PCR_PID                    = 0x%02x  (printf_PMT_Data) \n", PMTpacket_header.PCR_PID);
    fprintf(fp, "PMTpacket_header.program_info_length        = 0x%04x  (printf_PMT_Data) \n", PMTpacket_header.program_info_length);
    fprintf(fp, "\n");
}

//打印输出PMT头结构体
void printf_PMT_Data(PMT_packet_header PMTpacket_header)
{
    printf("PMTpacket_header.table_id                   = 0x%02x  (printf_PMT_Data) \n", PMTpacket_header.table_id);
    printf("PMTpacket_header.section_systax_indicator   = 0x%02x  (printf_PMT_Data) \n", PMTpacket_header.section_systax_indicator);
    printf("PMTpacket_header.section_length             = 0x%02x  (printf_PMT_Data) \n", PMTpacket_header.section_length);
    printf("PMTpacket_header.program_number             = 0x%02x  (printf_PMT_Data) \n", PMTpacket_header.program_number);
    printf("PMTpacket_header.version_number             = 0x%02x  (printf_PMT_Data) \n", PMTpacket_header.version_number);
    printf("PMTpacket_header.current_next_indicator     = 0x%02x  (printf_PMT_Data) \n", PMTpacket_header.current_next_indicator);
    printf("PMTpacket_header.section_number             = 0x%02x  (printf_PMT_Data) \n", PMTpacket_header.section_number);
    printf("PMTpacket_header.last_secton_number         = 0x%02x  (printf_PMT_Data) \n", PMTpacket_header.last_secton_number);
    printf("PMTpacket_header.PCR_PID                    = 0x%02x  (printf_PMT_Data) \n", PMTpacket_header.PCR_PID);
    printf("PMTpacket_header.program_info_length        = 0x%04x  (printf_PMT_Data) \n", PMTpacket_header.program_info_length);
    printf("\n");
}

//指针偏移函数，将ts_data经过 pointer_field 偏移后的数据重新赋值给柔性数组：
void shift_PMT_data(PMT_Data* (*PMT_Data_path), unsigned int payload_unit_start_indicator)
{
    int newsize = 0;

    switch (payload_unit_start_indicator)
    {
        case 1:
        {
            //此包有 pointer_field，同时表示一个新的 section 的开始
            //printf("\n have pointer_field     (TS_PAT_Analyse) \n");
            int pointer_field = (*PMT_Data_path)->PMT_Data[4];
            //printf("TSpackethead.pointer_field = %d (TS_PAT_Analyse) \n", pointer_field);

            //先计算指针的偏移
            //指针最初指向包头，首先向后 4 位，跳过包头数据，然后跳过 1 个字节的 pointer_field ，最后跳过 pointer_field 数值的字节数，得到负载数据
            //最后将TS包偏移地址导入PAT_DATA，char数据占一个字节
            newsize = ((*PMT_Data_path)->section_all_length - (pointer_field + 1 + 4));

            //printf("\n shift_newsize = %d     (shift_ts_data) \n", newsize);

            PMT_Data* new_PMT_Data = malloc(sizeof (PMT_Data) + newsize * sizeof (char));
            if (new_PMT_Data == NULL)
            {
                return;
            }

            memcpy(new_PMT_Data->PMT_Data, ((*PMT_Data_path)->PMT_Data + (pointer_field + 1 + 4)), newsize);  //复制内存时，应该从偏移后的位置开始复制
            new_PMT_Data->section_all_length = newsize;  //更新数据长度
            new_PMT_Data->PMT_PID = (*PMT_Data_path)->PMT_PID;
            new_PMT_Data->Program_number = (*PMT_Data_path)->Program_number;

            free(*PMT_Data_path);      //释放最开始的指针

            *PMT_Data_path = new_PMT_Data;      //数据指针重定向

            break;
        }

        case 0:
        {
            //此包无 pointer_field，也不占用pointer_field的一个字节
            //printf("\n hav't pointer_field    (TS_PAT_Analyse) \n");
            int pointer_field = 0;
            //无 pointer_field 则包头数据后全为负载数据，将负载数据导入 PAT_Data[] 数组

            newsize = ((*PMT_Data_path)->section_all_length - (pointer_field + 0 + 4));
            PMT_Data* new_PMT_Data = malloc(sizeof (PMT_Data) + newsize * sizeof (char));
            if (new_PMT_Data == NULL)
            {
                return;
            }

            memcpy(new_PMT_Data->PMT_Data, ((*PMT_Data_path)->PMT_Data + (pointer_field + 0 + 4)), newsize);
            new_PMT_Data->section_all_length = newsize;  //更新数据长度
            new_PMT_Data->PMT_PID = (*PMT_Data_path)->PMT_PID;
            new_PMT_Data->Program_number = (*PMT_Data_path)->Program_number;

            free(*PMT_Data_path);      //释放最开始的指针

            *PMT_Data_path = new_PMT_Data;      //数据指针重定向

            break;
        }
    }

    //printf("shift_ts_data is over (shift_ts_data) \n\n");
}





















