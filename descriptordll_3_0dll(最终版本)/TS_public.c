#include "TS_public.h"
#include "TS_PAT.h"
#include "TS_PMT.h"
#include "TS_CAT.h"
#include "TS_NIT.h"
#include "TS_SDT.h"
#include "TS_TDT.h"
#include "TS_EIT.h"
#include "TS_EIT_0X50.h"
#include "TS_CRC.h"

//定义变量


int TS_packet_first_byte = 0;       //定义包的首个比特位
TS_packet_header TSpackethead;

//打开文件
FILE* open_TS(const char *file_path)
{
    FILE* file_handle;
    printf("file path : %s", file_path);
    
    int err = fopen_s(&file_handle, file_path, "rb+");
    
    if (err != 0) {
        printf("Error opening file: %d\n", err);
        return NULL;
    }
    if (NULL == file_handle)
    {
        perror("fopen");
        printf("open file error !\n");

        return NULL;
    }
    else
    {
        printf("\n open file success ! \n");
        //printf("the file_handle is %ld \n", ftell(file_handle)); //输出指针位置
        return file_handle;
    }
}


//关闭文件
int close_TS(FILE * file_handle)
{
    fclose(file_handle);
    printf("\nTS PARSER IS OVER \n close file \n\n");

    return 1;
}

void remove_all_file()
{
    //删除上次的文件，重新生成
    remove("PAT.txt");
    remove("CAT.txt");
    remove("SDT.txt");
    remove("BAT.txt");
    remove("TDT.txt");
    remove("TOT.txt");
    remove("NIT.txt");
    remove("PMT.txt");
    remove("EIT_0X4E.txt");
    remove("EIT_0X50.txt");
    remove("EIT_0X50_event.txt");
}

//判断是204还是188的包
int judged_ts_188_or_204(FILE * file_handle)
{
    fseek(file_handle, 0, SEEK_SET);        //指针回归初始最开始位置
    //printf("11111111111111111the file_handle is %d \n", ftell(file_handle)); //输出指针位置____调试用

    while (!feof(file_handle))
    {
        TS_packet_first_byte = fgetc(file_handle);
        //printf("22222222222222222the file_handle is %d \n", ftell(file_handle)); //输出指针位置____调试用

        if (0x47 == TS_packet_first_byte)
        {
            fseek(file_handle, 187, SEEK_CUR);          //先偏移187看看情况
            TS_packet_first_byte = fgetc(file_handle);

            if (0x47 == TS_packet_first_byte)
            {
                printf("the ts packet is 188 !!!!!!!!!!!!!!!!\n\n");
                fseek(file_handle, 0, SEEK_SET);        //指针置初始位置
                //printf("\njudged_ts_188_or_204 is over!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n");
                return 188;
            }
            else
                fseek(file_handle, -187, SEEK_CUR);     //发现不是188，回归之前的位置

            fseek(file_handle, 203, SEEK_CUR);          //再偏移203看看情况
            TS_packet_first_byte = fgetc(file_handle);

            if (0x47 == TS_packet_first_byte)
            {
                printf("the ts packet is 204 !!!!!!!!!!!!!!!!\n\n");
                fseek(file_handle, 0, SEEK_SET);        //指针置初始位置
                //printf("\njudged_ts_188_or_204 is over!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n");
                return 204;
            }
        }
    }
    return 0;
}



//输出文件大小
int File_size(FILE *file_handle)
{
    int file_size = 0;  //文件大小
    //printf("the file_handle is %ld \n", ftell(file_handle)); //输出指针位置
    fseek(file_handle,0,SEEK_END);  //指针file_handle将以SEEK_END位置偏移0个位置，即将指针移动到文件尾
    file_size = ftell(file_handle);

    return file_size;
}


//读取一个完整的包的字节到包缓存区
//Read_TS_packet(file_handle, buffer, 188);   //继续写入188个bit的包数据
void Read_TS_packet(FILE *file_handle, unsigned char *packet_buf, int package_length)
{
    fread(packet_buf, package_length, 1, file_handle);
}


//直接返回包的PID（该函数已经弃用）
short abstract_PID(FILE *file_handle, int package_length)
{
    short package_PID = 0;
    unsigned char buffer[204] = {0};    //TS.Packet直接定义大小为204
    Read_TS_packet(file_handle, buffer, package_length);   //写入对应长度的包数据进PID的buffer

    if(0x47 != buffer[0])       //包头如果不是0X47则直接报错，同时也能判断文件到末尾
    {
        printf("the packet buffer error!!!!!!!!!!!!!!!!!!!!  \n");
        return 11111;   //包错误代码
    }

    unsigned char *temp = buffer;

    package_PID = (temp[1] & 0x1f)<<8 | temp[2];    //提取13位PID
    return package_PID;
}
//由于没有采用结构体，在之后分析不方便，更改后换成下面的函数



//TS包分析 一级函数
//对包头结构体的各项数据进行细致分析，进入二级函数。
//输入参数为，包头结构体，完整包的指针，包的长度
int read_packagehead_two(TS_packet_header *TSpackethead, unsigned char *packetbuffer, int package_length)   //三大判断及其下级传递
{
    //判断一： 这个包是否有错误
    if(0x47 != TSpackethead->sync_byte)
    {
        printf("\n  fun: read_packagehead_two is error , the packet first bit is not 0x47!  (read_packagehead_two) \n");
    }

    //判断二： 这个包是否有传输错误
    if(1 == TSpackethead->transport_error_indicator)
    {
        printf("\n  fun: read_packagehead_two is error , this package have transport error. (read_packagehead_two) \n");
    }

    //判断三： 这个包是什么PID
    switch (TSpackethead->PID)
    {
        case 0x0000 :
        {
            //PAT
            //printf("find PAT\n");
            TS_PAT_Analyse(packetbuffer, package_length);   //根据PID包头将这个完整的包直接给PAT分析函数里
            //printf_PMT_PID(0);  //该输出了所有的 PMT 的 PID  存储在 PMT_PID PMT_PID_Data; 这个结构体中
            break;
        }
        case 0x0001 :
        {
            //CAT
            TS_CAT_Analyse(packetbuffer, package_length);
            break;
        }
        case 0x0010 :
        {
            //NIT
            TS_NIT_Analyse(packetbuffer, package_length);
            break;
        }
        case 0x0014 :
        {
            //TDT & TOT
            TS_TDT_Analyse(packetbuffer, package_length);
            break;
        }
        case 0x0011 :
        {
            //SDT & BAT
            TS_SDT_Analyse(packetbuffer, package_length);
            break;
        }
        case 0x0012 :
        {
            //EIT
            TS_EIT_Analyse(packetbuffer, package_length);
            break;
        }
        default:
        {
            //循环判断 PMT 的 pid
            if(PMT_PID_Data.collected_PMT_number == PMT_PID_Data.program_all_number)
            {
                break;
            }
            for(i = 0; i < PMT_PID_Data.program_all_number; i++)
            {
                if((PMT_PID_Data.PMT_PID[i] == TSpackethead->PID) && (PMT_PID_Data.collected_PMT_ok_sign[i] != 1))
                {
                    printf("find PMT_PID_Data.PMT_PID[%d] = TSpackethead->PID = %d \n", i, TSpackethead->PID);
                    PMT_PID_Data.collected_PMT_ok_sign[i] = 1;
                    //若匹配成功则进入对应的具体PMT分析
                    TS_PMT_Analyse(PMT_PID_Data.PMT_PID[i] ,PMT_PID_Data.program_all_number, packetbuffer, package_length, i);
                    PMT_PID_Data.collected_PMT_number++;
                }
            }
            break;
        }
    }
    return 1;
}

void printf_PMT_PID(int output)     //输出 PAT 数据
{
    if(1 == output)
    {
        for(i = 0; i < PMT_PID_Data.program_all_number; i++)
        {
            printf("Program_number =  0x%04x ", PMT_PID_Data.Program_number[i]);
            printf("PMT_PID = 0x%04x \n", PMT_PID_Data.PMT_PID[i]);
        }
    }
}

void printf_TSpacket_header(TS_packet_header *TSpackethead)
{
    printf("TSpackethead->sync_byte                     = 0x%02x    (printf_TSpacket_header) \n", TSpackethead->sync_byte);
    printf("TSpackethead->transport_error_indicator     = 0x%02x    (printf_TSpacket_header) \n", TSpackethead->transport_error_indicator);
    printf("TSpackethead->payload_unit_start_indicator  = 0x%02x    (printf_TSpacket_header) \n", TSpackethead->payload_unit_start_indicator);
    printf("TSpackethead->transport_priority            = 0x%02x    (printf_TSpacket_header) \n", TSpackethead->transport_priority);
    printf("TSpackethead->PID                           = 0x%02x    (printf_TSpacket_header) \n", TSpackethead->PID);
    printf("TSpackethead->transport_scrambling_control  = 0x%02x    (printf_TSpacket_header) \n", TSpackethead->transport_scrambling_control);
    printf("TSpackethead->adaption_field_control        = 0x%02x    (printf_TSpacket_header) \n", TSpackethead->adaption_field_control);
    printf("TSpackethead->continuity_counter            = 0x%02x    (printf_TSpacket_header) \n", TSpackethead->continuity_counter);
    printf("TSpackethead->pointer_field                 = 0x%02x    (printf_TSpacket_header) \n", TSpackethead->pointer_field);


}

// 1  读取一个TS包头文件到包头结构体中
TS_packet_header Import_package_head(TS_packet_header *TSpackethead, unsigned char *packetbuffer, int i)
{
    //向结构体写入数据

    TSpackethead->sync_byte = packetbuffer[0];  // 同步字节，8位，固定值为0x47
    TSpackethead->transport_error_indicator = packetbuffer[1] >> 7;	// 到了第二个字节 右移 8 1000 0000 则选择了1
    TSpackethead->payload_unit_start_indicator = (packetbuffer[1] >> 6) & 0x01;
    TSpackethead->transport_priority = (packetbuffer[1] >> 5) & 0x01;
    TSpackethead->PID = ((packetbuffer[1] & 0x1F) << 8) | packetbuffer[2];
    TSpackethead->transport_scrambling_control = packetbuffer[3] >> 6;
    TSpackethead->adaption_field_control = (packetbuffer[3] >> 4) & 0x03;
    TSpackethead->continuity_counter = packetbuffer[3] & 0x0f;

    TSpackethead->pointer_field = 0;        //先初始化为0，后续在分析中赋予相应的值
    //printf("TS_packet_header -> PID  ==  %d  \n", TSpackethead->PID);
    if(1 == i)
    {
        printf_TSpacket_header(TSpackethead);
    }

    return *TSpackethead;
}


// 2 将结构体中的 TSpackethead->PID 读取并返回
int read_packagehead_and_write_structure(FILE *file_handle, int package_length)
{
    int compilation = 0;    //条件编译选择
    if (package_length == 188)
        compilation = 0;
    else if (package_length == 204)
        compilation = 1;

#if compilation
    unsigned char buffer[204] = { 0 };
#else
    unsigned char buffer[188] = { 0 };
#endif


    TS_packet_header *TSpackethead_path = &TSpackethead;    // TS包头指针
    //printf("TSpackethead->PID = %d", TSpackethead->PID);

    Read_TS_packet(file_handle, buffer, package_length);   //写入对应长度的包数据进PID的buffer

    if(0x47 != buffer[0])       //包头如果不是0X47则直接报错，同时也能判断文件到末尾
    {
        //long position = ftell(file_handle);   //文件指针输出位置，调试用
        //printf("File pointer is pointing to address: %p (interface_main)\n", (void*)position);

        printf("the packet buffer error!!!!!!!!!!!!!!!!!!!!     (read_packagehead_and_writer_structure) \n");
        return 11111;   //包错误代码，顺便判断文件末尾
    }

    Import_package_head(TSpackethead_path, buffer, 0);     //写入数据进buffer
    //对包头数据进行分析

    read_packagehead_two(TSpackethead_path, buffer, package_length);    //对包头结构体的各项数据进行细致分析，包分析一级函数。

    //printf("TS_packet_header -> PID  ==  %d  \n", TSpackethead_path->PID);
    return TSpackethead_path->PID;
}


int Analyse_descriptor()
{

}
