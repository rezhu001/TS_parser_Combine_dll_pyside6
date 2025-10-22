#ifndef TS_CAT_H
#define TS_CAT_H

#include "TS_public.h"


//保存CAT数据的柔性数组
typedef struct CAT_Data
{
    int section_all_length;
    unsigned char CAT_Data[];
}CAT_Data;


typedef struct CAT_packet_header
{
    unsigned int table_id                           : 8;
    unsigned int section_systax_indicator           : 1;
    unsigned int section_length                     :12;
    unsigned int version_number                     : 5;
    unsigned int current_next_indicator             : 1;
    unsigned int section_number                     : 8;
    unsigned int last_secton_number                 : 8;

}CAT_packet_header;


int  TS_CAT_Analyse(unsigned char *packetbuffer, int package_length);
void shift_TS_CAT_data(CAT_Data* (*PAT_CAT_Data_Path), unsigned int payload_unit_start_indicator);
void Import_CAT_head(unsigned char *CAT_Data, CAT_packet_header* CATpacket_header, int i);

void printf_CAT_Data(CAT_packet_header CATpacket_header, FILE *fp);
void truncature_package_get_section3(CAT_Data* (*CAT_Data_Path), int section_length);
void analysis_CAT_descriptor(CAT_Data* CAT_Data_Path);


#endif // TS_CAT_H
