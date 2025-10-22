#ifndef TS_NIT_H
#define TS_NIT_H

#include "TS_public.h"


typedef struct NIT_package_data
{
    int package_data_length;
    unsigned char package_data[];

}NIT_package_data;

typedef struct NIT_Section_data
{
    int section_number;
    int section_length;
    unsigned char NIT_Section_data[];

}NIT_Section_data;


typedef struct NIT_ALL_Data
{
    int section_all_number;     //一共有多少个 section
    int section_number;         //目前有多少section

}NIT_ALL_Data;


typedef struct NIT_packet_header
{
    unsigned int table_id                           : 8;
    unsigned int section_systax_indicator           : 1;
    unsigned int section_length                     :12;
    unsigned int network_id                         :16;
    unsigned int version_number                     : 5;
    unsigned int current_next_indicator             : 1;
    unsigned int section_number                     : 8;
    unsigned int last_secton_number                 : 8;
    unsigned int network_descriptors_length         :12;

}NIT_packet_header;




int TS_NIT_Analyse(unsigned char *packetbuffer, unsigned int package_length);
TS_packet_header Import_package_head(TS_packet_header *TSpackethead, unsigned char *packetbuffer, int i);
void shift_NIT_data(NIT_package_data* (*NIT_packagedata_path), unsigned int payload_unit_start_indicator);
void Import_NIT_head(unsigned char *PAT_Data, NIT_packet_header* NIT_packetheader, int i);
void printf_NIT_data(NIT_packet_header NIT_packetheader);
void fprintf_NIT_data(NIT_packet_header NIT_packetheader, FILE *fp);


#endif // TS_NIT_H
