#include "TS_PAT.h"

//变量

unsigned PAT_num = 0;   //PAT包判断标志位
int effective_PAT_Table = 0;

//extern PMT_PID PMT_PID_Data;
//extern cJSON* ts_json;
//extern FILE* ts_json_fp;
//extern char* ts_json_str;

int version_number = 0;
int first_import_version_number = 1;
int update_PMT = 0;

PAT_packet_header PATpacket_header = {0};

// PAT分析 TS包分析二级函数，导入参数为一个包的长度和包缓存区的首地址（存了包的数组），这个包是一个完整的 TS 包，包括了 TS 的包头
int  TS_PAT_Analyse(unsigned char *packetbuffer, int package_length)
{
    //测试输出用
//    printf("\n TS_PAT_Analyse fun   (TS_PAT_Analyse) \n ");
//    for(i = 0; i < package_length; i++)
//    {
//        printf(" 0x%02x ", *(packetbuffer + i));    //输出这个包
//    }

    //将数据写入结构体（写入PAT包头前，要处理掉 TS 的包头数据）
    //首先验证TS包头的信息
    TS_packet_header  TSpackethead = {0};                   //初始化包头结构体

    //printf("Import_package_head     (TS_PAT_Analyse) \n");

    Import_package_head(&TSpackethead,  packetbuffer, 0);  //将结构体数据输入创建的包头结构体

    if(0x00 != TSpackethead.PID)
        return 0;
    if(package_length > 204)
        return 0;


    PAT_PMT_Data* Pat_Pmt_Data_Path = malloc(sizeof (PAT_PMT_Data) + package_length * sizeof (unsigned char));   //初始化PAT数据，柔性数组！
    if (Pat_Pmt_Data_Path == NULL)
    {
        return 0;
    }

    //拷贝数据
    memcpy(Pat_Pmt_Data_Path->PAT_PMT_Data, packetbuffer, package_length);
    Pat_Pmt_Data_Path->section_all_length = package_length;
    shift_TS_PAT_data(&Pat_Pmt_Data_Path, TSpackethead.payload_unit_start_indicator);   //数据偏移修正

    //数据先写入结构体：
    Import_PAT_head(Pat_Pmt_Data_Path->PAT_PMT_Data, &PATpacket_header, 0);

    //printf("first_import_version_number = %d (TS_PAT_Analyse)\n", first_import_version_number);
    //printf("version_number = %d              (TS_PAT_Analyse)\n", version_number);

    switch (first_import_version_number)    //是否首次首包
    {
        case 1:
        {
            version_number = PATpacket_header.version_number;
            first_import_version_number = 0;
            break;
        }
        case 0:
        {
            if(version_number == PATpacket_header.version_number)
            {
                return 1;   //版本号没发生改变，不需要重新更新PAT
            }
            else
            {
                printf("version_number is change    (TS_PAT_Analyse) \n");
                break;
            }
        }
    }

    memset(&PMT_PID_Data, 0, sizeof (PMT_PID_Data));    //结构体所有的值赋 0

    if(1 == TSpackethead.payload_unit_start_indicator)
    {
        //首包处理
        if(0x00 != PATpacket_header.table_id)   //判断 table.id
        {
            printf("table_id error, not is PAT.table_id  (TS_PAT_Analyse) \n");
            return 0;
        }

        //二： 判断 current_next_indicatior 这个表是否可用
        if(0 == PATpacket_header.current_next_indicator)
        {
            printf("PAT_Data is N/A     (TS_PAT_Analyse) \n");
            return 0;
        }

        //其实前面应该加上 section_length 长度判断，若小于一个包就可以直接进入偏移
        truncature_package_get_section1(&Pat_Pmt_Data_Path, PATpacket_header.section_length);    //偏移，前向判断，数据提取
        for(i = 0; i < Pat_Pmt_Data_Path->section_all_length; i++)
        {
            printf(" 0x%02x ", Pat_Pmt_Data_Path->PAT_PMT_Data[i]);
        }

        //解析PAT表格：
        Parsing_PAT_table(Pat_Pmt_Data_Path);
    }
    else if (0 == TSpackethead.payload_unit_start_indicator)
    {
        //次包处理
        printf("the package not first!  (TS_PAT_Analyse) \n");
        return 0;
    }

    free(Pat_Pmt_Data_Path);
    return 1;
}


//解析PAT表格：
void Parsing_PAT_table(PAT_PMT_Data* Pat_Pmt_Data_Path)
{

    printf("\nData length is %d \n", Pat_Pmt_Data_Path->section_all_length);

    //创建 TXT 
    FILE* fp;
    int err = fopen_s(&fp, "PAT.txt", "w");
    if (err != 0) {
        printf("Error opening file: %d\n", err);
        return;
    }
    if(NULL == fp)
    {
        printf("PAT FILE not output");
        return;
    }
    
    //表头输出到 终端 & txt
    printf_PAT_Data(PATpacket_header, fp);

    //将数据加入 JSON
    cJSON* PAT = cJSON_CreateObject();  //创建一个PAT表头节点
    cJSON_AddItemToObject(ts_json, "PAT", PAT); //将json_header加入到ts_json中

    cJSON* PAT_Section_0 = cJSON_CreateObject();  //创建一个PAT section 首包首段 节点 PAT_Section_0
    cJSON_AddItemToObject(PAT, "section 0", PAT_Section_0); //将 json_header 加入到 PAT_Section_0 中

    cJSON* PAT_header = cJSON_CreateObject();  //创建一个PAT_header节点
    cJSON_AddItemToObject(PAT_Section_0, "PAT_header", PAT_header); //将PAT_header加入到PAT中

    //给PAT表头节点加入json数据
    cJSON_AddStringToObject(PAT_header, "table_name", "PAT");
    cJSON_AddNumberToObject(PAT_header, "table_id", PATpacket_header.table_id);
    cJSON_AddNumberToObject(PAT_header, "section_systax_indicator", PATpacket_header.section_systax_indicator);
    cJSON_AddNumberToObject(PAT_header, "section_length", PATpacket_header.section_length);
    cJSON_AddNumberToObject(PAT_header, "transport_stream_id", PATpacket_header.transport_stream_id);
    cJSON_AddNumberToObject(PAT_header, "version_number", PATpacket_header.version_number);
    cJSON_AddNumberToObject(PAT_header, "current_next_indicator", PATpacket_header.current_next_indicator);
    cJSON_AddNumberToObject(PAT_header, "section_number", PATpacket_header.section_number);
    cJSON_AddNumberToObject(PAT_header, "last_secton_number", PATpacket_header.last_secton_number);

    printf("section data is :  \n");
    for (i = 0; i < Pat_Pmt_Data_Path->section_all_length; i++)
    {
        printf("%d ", Pat_Pmt_Data_Path->PAT_PMT_Data[0]);
    }
    printf("\n");


    cJSON* programs = cJSON_CreateArray();  //创建一个 programs 节点
    cJSON_AddItemToObject(PAT_Section_0, "programs", programs); //将 programs 加入到 PAT_Section_0 中
    

    //循环输出PAT表格内容
    for(i = 0; i < Pat_Pmt_Data_Path->section_all_length - 4; i+=4)
    {
        PAT_table_Data PAT_Table = {0};
        PAT_Table.program_number = (Pat_Pmt_Data_Path->PAT_PMT_Data[i] << 8) | Pat_Pmt_Data_Path->PAT_PMT_Data[i+1];
        PAT_Table.reserved = (Pat_Pmt_Data_Path->PAT_PMT_Data[i+2] >> 5);
        PAT_Table.network_id = (((Pat_Pmt_Data_Path->PAT_PMT_Data[i+2] & 0x1f) << 8) | Pat_Pmt_Data_Path->PAT_PMT_Data[i+3]);
        printf_PAT_table_data(PAT_Table, 1, fp);


        PMT_PID_Data.Program_number[i/4] = PAT_Table.program_number;
        PMT_PID_Data.PMT_PID[i/4] = PAT_Table.network_id;
        PMT_PID_Data.program_all_number ++;

        cJSON* program_data = cJSON_CreateObject();
        cJSON_AddItemToArray(programs, program_data);
        cJSON_AddNumberToObject(program_data, "Program_number", PAT_Table.program_number);
        cJSON_AddNumberToObject(program_data, "Program_PID = ", PAT_Table.network_id);
    }
    

    //输出 section 数据

    fprintf(fp, "section_number = %d  (printf_PAT_Data) \n", PATpacket_header.section_number);
    printf("section_number  = %d : \n", PATpacket_header.section_number);


    cJSON* section_data = cJSON_CreateArray();  //创建一个 section_data 节点
    cJSON_AddItemToObject(PAT_Section_0, "section_data", section_data); //将 section_data 加入到 PAT_Section_0 中
    for (i = 0; i < Pat_Pmt_Data_Path->section_all_length; i++)
    {
        cJSON* data = cJSON_CreateNumber(Pat_Pmt_Data_Path->PAT_PMT_Data[i]);
        cJSON_AddItemToArray(section_data, data);
    }

    for(i = 0; i < Pat_Pmt_Data_Path->section_all_length; i++)
    {
        printf("%02x ", Pat_Pmt_Data_Path->PAT_PMT_Data[i]);
        fprintf(fp, "%02x ", Pat_Pmt_Data_Path->PAT_PMT_Data[i]);
    }
    printf("\n\n");
    fprintf(fp, "\n\n");

    printf("crc = 0x");
    fprintf(fp, "crc = 0x");

    cJSON* CRC = cJSON_CreateArray();  //创建一个 section_data 节点
    cJSON_AddItemToObject(PAT_Section_0, "CRC", CRC); //将 section_data 加入到 PAT_Section_0 中

    //输出CRC
    for(i = Pat_Pmt_Data_Path->section_all_length - 4; i < Pat_Pmt_Data_Path->section_all_length; i++)
    {
        printf("%02x", Pat_Pmt_Data_Path->PAT_PMT_Data[i]);
        fprintf(fp, "%02x", Pat_Pmt_Data_Path->PAT_PMT_Data[i]);

        cJSON* CRC_data = cJSON_CreateNumber(Pat_Pmt_Data_Path->PAT_PMT_Data[i]);
        cJSON_AddItemToArray(CRC, CRC_data);
    }
    printf("\n\n");
    fprintf(fp, "\n\n");


    //将全部数据存入 ts_json 根节点并输出
    ts_json_str = cJSON_Print(ts_json);
    printf("add_PAT_JSON :\n %s \n", ts_json_str);
    fclose(fp);

    PMT_PID_Data.collected_PMT_number = 0;
}

void printf_PAT_table_data(PAT_table_Data PAT_Table, int output, FILE *fp)
{
    if(output == 1)
    {
        //printf(" program_number = 0x%04x \n pid = 0x%04x \n",PAT_Table.program_number, PAT_Table.network_id);
        fprintf(fp, "program_number = 0x%04x    pid = 0x%04x \n",PAT_Table.program_number, PAT_Table.network_id);
    }
}

//section 小于一个 package，过小，前向截取
void truncature_package_get_section1(PAT_PMT_Data* (*Pat_Pmt_Data_Path), int section_length)
{
    int size = section_length - 5;
    PAT_PMT_Data* new_Data_Path = malloc(sizeof (PAT_PMT_Data) + size * sizeof (unsigned char));
    if (new_Data_Path == NULL)
    {
        return;
    }

    memcpy(new_Data_Path->PAT_PMT_Data, (*Pat_Pmt_Data_Path)->PAT_PMT_Data + 8, size);
    new_Data_Path->section_all_length = size;
    free(*Pat_Pmt_Data_Path);

    *Pat_Pmt_Data_Path = new_Data_Path;
}


// PAT 包写入结构体函数，将包数据写入结构体
//输入除去TS包头的PAT数据指针，对其结构体进行初始化赋值
void Import_PAT_head(unsigned char *PAT_Data, PAT_packet_header* PATpacket_header, int i)
{
    //
    PATpacket_header->table_id                   =   PAT_Data[0];
    PATpacket_header->section_systax_indicator   =   PAT_Data[1] >> 7;
    PATpacket_header->zero                       =   PAT_Data[1] >>6 & 0X1;
    PATpacket_header->reserved_1                 =   PAT_Data[1] >> 4 & 0x03;
    PATpacket_header->section_length             = ((PAT_Data[1] & 0x0f) << 8) | PAT_Data[2];
    PATpacket_header->transport_stream_id        = ( PAT_Data[3] << 8 ) | PAT_Data[4];
    PATpacket_header->reserved_2                 =   PAT_Data[5] >> 6;
    PATpacket_header->version_number             = ( PAT_Data[5] >> 1 ) & 0x1f;
    PATpacket_header->current_next_indicator     = ( PAT_Data[5] << 7) >> 7;
    PATpacket_header->section_number             =   PAT_Data[6];
    PATpacket_header->last_secton_number         =   PAT_Data[7];

    if(1 == i)
    {
       //printf_PAT_Data(*PATpacket_header);
    }
}


//输出 PAT 结构体的全体数据
void printf_PAT_Data(PAT_packet_header PATpacket_header, FILE *fp)
{
    printf("PATpacket_header.table_id                   = 0x%02x  (printf_PAT_Data) \n", PATpacket_header.table_id);
    printf("PATpacket_header.section_systax_indicator   = 0x%02x  (printf_PAT_Data) \n", PATpacket_header.section_systax_indicator);
    //printf("PATpacket_header.zero                       = 0x%02x  (printf_PAT_Data) \n", PATpacket_header.zero);
    //printf("PATpacket_header.reserved_1                 = 0x%02x  (printf_PAT_Data) \n", PATpacket_header.reserved_1);
    printf("PATpacket_header.section_length             = 0x%02x  (printf_PAT_Data) \n", PATpacket_header.section_length);
    printf("PATpacket_header.transport_stream_id        = 0x%02x  (printf_PAT_Data) \n", PATpacket_header.transport_stream_id);
    //printf("PATpacket_header.reserved_2                 = 0x%02x  (printf_PAT_Data) \n", PATpacket_header.reserved_2);
    printf("PATpacket_header.version_number             = 0x%02x  (printf_PAT_Data) \n", PATpacket_header.version_number);
    printf("PATpacket_header.current_next_indicator     = 0x%02x  (printf_PAT_Data) \n", PATpacket_header.current_next_indicator);
    printf("PATpacket_header.section_number             = 0x%02x  (printf_PAT_Data) \n", PATpacket_header.section_number);
    printf("PATpacket_header.last_secton_number         = 0x%02x  (printf_PAT_Data) \n", PATpacket_header.last_secton_number);

    //printf("printf_PATpacket_header is over 111111111111111111111111111");

    fprintf(fp, "PATpacket_header.table_id                      =0x%02x  (printf_PAT_Data) \n", PATpacket_header.table_id);
    fprintf(fp, "PATpacket_header.section_systax_indicator      =0x%02x  (printf_PAT_Data) \n", PATpacket_header.section_systax_indicator);
    fprintf(fp, "PATpacket_header.section_length                =0x%02x  (printf_PAT_Data) \n", PATpacket_header.section_length);
    fprintf(fp, "PATpacket_header.transport_stream_id           =0x%02x  (printf_PAT_Data) \n", PATpacket_header.transport_stream_id);
    fprintf(fp, "PATpacket_header.version_number                =0x%02x  (printf_PAT_Data) \n", PATpacket_header.version_number);
    fprintf(fp, "PATpacket_header.current_next_indicator        =0x%02x  (printf_PAT_Data) \n", PATpacket_header.current_next_indicator);
    fprintf(fp, "PATpacket_header.section_number                =0x%02x  (printf_PAT_Data) \n", PATpacket_header.section_number);
    fprintf(fp, "PATpacket_header.last_secton_number            =0x%02x  (printf_PAT_Data) \n", PATpacket_header.last_secton_number);
    fprintf(fp, "\n");

    
    

}


//指针偏移函数，将ts_data经过 pointer_field 偏移后的数据重新赋值给柔性数组：
void shift_TS_PAT_data(PAT_PMT_Data* (*Pat_Pmt_Data_Path), unsigned int payload_unit_start_indicator)
{
    int newsize = 0;
    //printf("\n newsize = %d     (shift_ts_data) \n", newsize);
    //printf("\n (*Pat_Pmt_Data_Path)->section_all_length= %d     (shift_ts_data) \n", (*Pat_Pmt_Data_Path)->section_all_length);


    //printf("\n shift_ts_data is start (shift_ts_data)");
    switch (payload_unit_start_indicator)
    {
        case 1:
        {
            //此包有 pointer_field，同时表示一个新的 section 的开始
            //printf("\n have pointer_field     (TS_PAT_Analyse) \n");
            int pointer_field = (*Pat_Pmt_Data_Path)->PAT_PMT_Data[4];
            //printf("TSpackethead.pointer_field = %d (TS_PAT_Analyse) \n", pointer_field);

            //先计算指针的偏移
            //指针最初指向包头，首先向后 4 位，跳过包头数据，然后跳过 1 个字节的 pointer_field ，最后跳过 pointer_field 数值的字节数，得到负载数据
            //最后将TS包偏移地址导入PAT_DATA，char数据占一个字节
            newsize = ((*Pat_Pmt_Data_Path)->section_all_length - (pointer_field + 1 + 4));

            //printf("\n shift_newsize = %d     (shift_ts_data) \n", newsize);

            PAT_PMT_Data* new_TS_Data = malloc(sizeof (PAT_PMT_Data) + newsize * sizeof (unsigned char));
            if (new_TS_Data == NULL)
            {
                return;
            }

            memcpy(new_TS_Data->PAT_PMT_Data, ((*Pat_Pmt_Data_Path)->PAT_PMT_Data + (pointer_field + 1 + 4)), newsize);  //复制内存时，应该从偏移后的位置开始复制
            new_TS_Data->section_all_length = newsize;  //更新数据长度
            free(*Pat_Pmt_Data_Path);      //释放最开始的指针

            *Pat_Pmt_Data_Path = new_TS_Data;      //数据指针重定向

            break;
        }

        case 0:
        {
            //此包无 pointer_field，也不占用pointer_field的一个字节
            //printf("\n hav't pointer_field    (TS_PAT_Analyse) \n");
            int pointer_field = 0;
            //无 pointer_field 则包头数据后全为负载数据，将负载数据导入 PAT_Data[] 数组

            newsize = ((*Pat_Pmt_Data_Path)->section_all_length - (pointer_field + 0 + 4));
            PAT_PMT_Data* new_TS_Data = malloc(sizeof (PAT_PMT_Data) + newsize * sizeof (unsigned char));
            if (new_TS_Data == NULL)
            {
                return;
            }
            memcpy(new_TS_Data->PAT_PMT_Data, ((*Pat_Pmt_Data_Path)->PAT_PMT_Data + (pointer_field + 0 + 4)), newsize);
            new_TS_Data->section_all_length = newsize;  //更新数据长度
            free(*Pat_Pmt_Data_Path);      //释放最开始的指针

            *Pat_Pmt_Data_Path = new_TS_Data;      //数据指针重定向

            break;
        }
    }

    //printf("shift_ts_data is over (shift_ts_data) \n\n");
}

