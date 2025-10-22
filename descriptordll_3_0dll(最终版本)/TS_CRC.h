#pragma once
#ifndef TS_CRC_H
#define TS_CRC_H

//CRC查表法
unsigned int do_crc_table(unsigned char* ptr, int len);
//CRC直接计算法
unsigned int do_crc(unsigned char* ptr, int len);

#endif // 