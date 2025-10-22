#pragma once
#ifndef DESCRIPTOR_H_

typedef struct short_event_descriptor
{
    unsigned int descriptor_tag         : 8;
    unsigned int descriptor_length      : 8;
    unsigned int ISO_639_language_code  :24;
    unsigned int event_name_length      : 8;
    unsigned char event_name_char[20];
    unsigned int text_length            : 8;

}short_event_descriptor;

typedef struct Local_time_offset_descriptor
{
    unsigned int descriptor_tag             : 8;
    unsigned int descriptor_length          : 8;
    unsigned int country_code               : 24;
    unsigned int county_region_id           : 6;
    unsigned int local_time_offset_polarity : 1;
    unsigned int local_time_offset          : 16;
    unsigned int next_time_offset           : 16;

}Local_time_offset_descriptor;

typedef struct Parental_rating_descriptor
{
    unsigned int descriptor_tag     : 8;
    unsigned int descriptor_length  : 8;
    unsigned int country_code       : 24;
    unsigned int rating             : 8;

}Parental_rating_descriptor;



#endif // !DESCRIPTOR_H_
