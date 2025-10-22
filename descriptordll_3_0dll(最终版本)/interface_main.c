#include "interface_main.h"
#include "test.h"
//#include <pthread.h> 多线程库

//创建JSON object
cJSON* ts_json = NULL; //ts_json根节点
FILE* ts_json_fp = NULL;  //ts_json文件指针
char* ts_json_str = NULL;


int interface_main(const char * path)
{
    //TS_path
    //file_handle = open_TS(TS_path);

    if(strlen(path) == 0 || path == NULL)
    {
        printf("Error in the TS_parser.exe program's arguments\n");
        return 1;
    }

    printf("interface_main is run!\n");

    file_handle = open_TS(path);                                //打开文件





//int main(int argc, char* argv[])
//{
    //TS_path
    //file_handle = open_TS(TS_path);

    /*if (2 != argc || argv[0][0] == '\0')
    {
        printf("Error in the TS_parser.exe program's arguments\n");
        return 1;
    }*/

    //file_handle = open_TS(argv[1]);

//    file_handle = open_TS(TS_path);


    int file_size = File_size(file_handle);                 //文件大小
    printf("\nthe file size is %d      (main) \n", file_size);
    package_length  = judged_ts_188_or_204(file_handle);    //返回 package_length 的数（188或204），file_handle 为文件初始位置

    remove_all_file();  //清除预先生成的文件

    ts_json = cJSON_CreateObject(); //创建根节点，之后生成的所有 json 均在其中添加
    int ts_json_err = fopen_s(&ts_json_fp, "ts.json", "w");    //创建ts.json文件，ts_json_err 写入文件用
    if (ts_json_err != 0) {
        printf("Error opening file: %d\n", ts_json_err);
        return;
    }
    if (NULL == ts_json_fp)
    {
        printf("PAT.json  FILE not output");
        return;
    }


    //long position = ftell(file_handle);   //文件指针位置输出，调试寻址用
    //printf("File pointer is pointing to address: %p (interface_main)\n", (void*)position);

    while (1)   //循环解析开始
    {
        packagenum++;   //包数计数器+1

        if(feof(file_handle))   //检测文件是否结束
            break;

        package_PID = read_packagehead_and_write_structure(file_handle, package_length);    //TS包分析一级函数入口

        if(file_end == package_PID)    //特殊代码，表示文件到末尾了
            break;
    }


    fputs(ts_json_str, ts_json_fp);     //将 json 所有的数据写入文件
    /*int ret = fwrite(json_str, sizeof(char), strlen(json_str), json_fp);      //另一种写法
    if (ret == 0) {
        printf("写入文件失败！\n");
    }*/
    

    cJSON_free(ts_json_str);    //释放 json 指针
    fclose(ts_json_fp); //关闭ts.json文件
    close_TS(file_handle);  //关闭ts码流文件
    printf_log();

    return 0;
}


//以下函数均为测试 dll 用
int dll_test()  //基础输出测试
{
    printf(".dll file is ture loading !");
    return 1;
}


void printf_log()  //log输出
{
    //创建 TXT 
    FILE* fp;
    int err = fopen_s(&fp, "happy_happy_money.txt", "w");
    if (err != 0) {
        printf("Error opening file: %d\n", err);
        return;
    }
    if (NULL == fp)
    {
        printf("happy_happy_money not output");
        return;
    }
    fprintf(fp, "如果你觉得软件还不错，可以通过微信或者支付宝赞助作者，以激发作者潜力，也可以向他提交bug和不足，或许下个版本将会更新（也或许不会）\n\n联系方式：QQ：1036122953\n支付宝：17342978053\n\n\n致谢：至此感谢所有在项目过程中提供帮助的人们！\n");

    fclose(fp);
}

void teststring(const char* str, int size)  //传参测试
{
    printf("test str : %s (%d)", str, size);
    FILE* file_path;
    int err = fopen_s(&file_path, str, "r");
    if (err == 0)
    {
        printf("the file was open!!!!!!!!!!!!!!!!! \n");
    }
    else
    {
        printf("the file not openXXXXXXXXXXXXXXXXX \n");
        printf("error number is %d", err);
        return;
    }
    char str1[] = "sfdasfasf";

    //fprintf_s(file_path, "%s", str1);

    int numclosed = _fcloseall();
    printf("number of files closed by _fcloseall : %u \n", numclosed);

}
